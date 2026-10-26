//! The [`Machine`] a synthesized Verilog design is.
//!
//! The emitted design is one always-block over record and instruction cases,
//! with registered transactions driving the memory port and the host-call
//! handshake. This is that design evaluated in software: one pass of the
//! loop below is one clock edge of the emitted block, so what the counter
//! answers is the cycle count the design would take.
//!
//! Execution uses fixed arrays, private cells allocated when the image is
//! loaded, and caller-owned slices. Emission temporarily
//! collects record arms before assembling the complete circuit.

use ::core::{num::NonZeroU32, ops::Range};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    string::String,
    vec::Vec,
};

use ::polyasm_format::{
    access::Direction as MemoryDirection,
    board::{FpgaBoard, InstructionClass},
    executable::{
        AtomicOperation, ByteOrder, Instruction, Opcode, OperandLayout,
    },
    ir::Program,
    operands::carried,
    register::Register,
    spill::Slot,
    syscall::{self, Id, PointerWidth},
    width::{Width, width},
};
use ::polytime_core::{
    Result,
    capability::{
        Capabilities, Context, Design as VerilogDesign,
        Instructions as Available, Ordering as MemoryOrdering, Timing,
    },
    environment::{Calling, Environment},
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Selecting,
        Trapped,
    },
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    consts::HOST_CALL_WIDTH,
    consts::{CALL_DEPTH, RESULT_REGISTER},
    decode::{
        Comparison, Fields, Relation, Right, access, comparison, fields,
        frames, seek,
    },
    emit,
    options::VerilogMachineOptions,
    select::{self, Selected},
    sink::Sink,
};

/// Where one record's instructions live and how far its program counter runs.
///
/// Encoded byte windows and virtual program-counter extents have different
/// units and are named separately at the instruction-memory boundary.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Body {
    offset: u32,
    length: u32,
    code_size: u32,
}

/// The instruction image and the record table one design executes.
///
/// A design enters records by ordinal and steps each record's own program
/// counter from zero, so every record's instructions are re-framed here: a
/// program-counter-relative address keeps the linked address it names, and a
/// direct call names the record ordinal it enters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RecordTable {
    /// Every record's instructions, back to back in ordinal order.
    code: Vec<u8>,

    /// Where each record's instructions live, indexed by record ordinal.
    bodies: Vec<Body>,
}

impl RecordTable {
    /// Answers the record table of one linked image.
    ///
    /// The image defines its records at contiguous ordinals from zero, which
    /// is the table a design indexes.
    fn of(image: &::polytime_core::ir::Image) -> Result<Self> {
        use ::polyasm_format::{
            executable::{InstructionRecord, InstructionStream, instructions},
            ir::Site,
        };

        let mut code = Vec::new();
        let mut bodies = Vec::new();
        for function in image.functions() {
            if function.record.to_usize() != bodies.len() {
                bail!(
                    Unsupported,
                    "a design indexes records at contiguous ordinals, and \
                     record {} stands at position {}",
                    function.record,
                    bodies.len()
                )
            }
            let Some(offset) = u32::try_from_usize(code.len()) else {
                bail!(
                    OutOfMemory,
                    "the instruction image outgrows 32-bit offsets"
                )
            };
            let frames = match instructions(&function.code, function.code_size)
            {
                Ok(frames) => frames,
                Err(stopped) => bail!(
                    InvalidData,
                    "record {} frames as no instruction stream: {stopped}",
                    function.record
                ),
            };
            let mut framed = Vec::new();
            for (index, frame) in frames.enumerate() {
                let mut operands = frame.operands().to_vec();
                if frame.opcode().operand_layout()
                    == OperandLayout::RegisterDisplacement
                {
                    let word =
                        operands.last_chunk_mut::<4>().ok_or_else(|| {
                            error!(
                                InvalidData,
                                "an address carries no displacement"
                            )
                        })?;
                    let displacement = i64::from(i32::from_le_bytes(*word))
                        + i64::from(function.start);
                    *word = i32::try_from(displacement)
                        .map_err(|_| {
                            error!(
                                Unsupported,
                                "a linked address lies past the reach of a \
                                 displacement relative to its record"
                            )
                        })?
                        .to_le_bytes();
                }
                let Some(index) = u32::try_from_usize(index) else {
                    bail!(OutOfMemory, "a record outgrows 32-bit step indices")
                };
                if let Some(record) = image.callee(Site {
                    record: function.record,
                    index,
                }) {
                    let Some(target) = operands.last_chunk_mut::<4>() else {
                        bail!(
                            InvalidData,
                            "a direct call carries no record operand"
                        )
                    };
                    *target = record.to_le_bytes();
                }
                framed.push(InstructionRecord {
                    advance: frame.advance(),
                    opcode: frame.opcode(),
                    operand_offset: frame.operand_offset(),
                    operands,
                });
            }
            let stream = match InstructionStream::try_encoded(&framed) {
                Ok(stream) => stream,
                Err(stopped) => bail!(
                    InvalidData,
                    "record {} re-frames as no instruction stream: {stopped}",
                    function.record
                ),
            };
            if stream.code_size() != function.code_size {
                bail!(
                    InvalidData,
                    "record {} re-frames to {} program-counter units and \
                     links at {}",
                    function.record,
                    stream.code_size(),
                    function.code_size
                )
            }
            let Some(length) = u32::try_from_usize(stream.bytes().len()) else {
                bail!(OutOfMemory, "a record outgrows 32-bit byte lengths")
            };
            bodies.push(Body {
                offset,
                length,
                code_size: stream.code_size(),
            });
            code.extend_from_slice(stream.bytes());
        }
        Ok(Self { code, bodies })
    }
}

/// The instruction image and writable memories of one design.
struct Creating<'a> {
    code: Rc<[u8]>,
    bodies: Rc<[Body]>,
    linear: &'a mut [u8],
    object: &'a mut [u8],
}

/// What one clock edge settled the program counter on.
enum Edge {
    /// The design raised `done`, answering with `status`.
    Return { status: u32 },
    /// A direct call enters another record.
    Call { record: u32 },
    /// The program counter the next edge reads.
    Pc(u32),
}

/// One caller held while the software design evaluates its callee.
#[derive(Copy, Clone, Debug)]
struct Suspended {
    /// The record execution returns to.
    record: u32,
    /// The program counter execution resumes at.
    pc: u32,
    /// The caller's stack pointer.
    stack: u64,
    ceiling: u64,
}

impl Suspended {
    const EMPTY: Self = Self {
        record: 0,
        pc: 0,
        stack: 0,
        ceiling: 0,
    };
}

/// One emitted record's arms before the complete circuit is assembled.
struct EmittedRecord {
    record: u32,
    arms: Range<usize>,
}

/// Which port one instruction drove, which is what decides its stall.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Port {
    /// Nothing outside the register file is touched.
    None,
    /// The memory port is driven.
    Memory,
    /// One checked frame update and its serialized saved-register accesses.
    Frame(usize),
    /// Each copied byte requires a load and a store after one setup cycle.
    Copy(u64),
    /// The memory port is held for one indivisible transaction.
    Atomic,
    /// The host handshake is driven.
    Host,
    /// Another PolyASM record is entered.
    Call,
    /// A transfer is taken, so the fetch ahead of it is thrown away.
    Taken,
}

/// The machine a Verilog image is.
///
/// `REGISTERS` is the width of the file the design is synthesized with.
/// Linear memory is the block RAM behind the memory port, lent by the
/// caller, and the guest stack descends from its top by no more than the
/// options allow.
///
/// Starting a record preserves the integer file the host prepared, moves the
/// stack pointer to the top of memory and resets the cycle counter. This is
/// the invocation boundary: arguments are written through
/// [`Environment::registers`] before [`Environment::enter`] and the returned
/// values remain there afterward.
///
/// The fields a caller reads and sets are the policy of the design.
/// [`Default`] reads the design under the default policy over zero bytes of
/// image and memory, and [`TryFrom`] over that policy, a linked image, its
/// linear memory and an object buffer, in that order, reads the design that
/// executes the image and writes its Verilog into the buffer.
pub struct VerilogMachine<
    'a,
    const REGISTERS: usize = { crate::consts::OFFER_REGISTERS },
> {
    /// The number this machine answers when a guest asks which one it is.
    pub identity: u32,

    /// How many bits wide an address the emitted design carries.
    pub address_bits: u32,

    /// What every emitted module name begins with.
    pub module_prefix: String,

    /// How many bits wide one register of the emitted file is.
    pub register_bits: u32,

    /// Whether the emitted reset is asserted high.
    pub reset_active_high: bool,

    /// How many bytes at the top of linear memory the guest stack takes at
    /// most.
    pub stack_bytes: u64,

    /// The exact FPGA board this design is synthesized for.
    ///
    /// A generic FPGA is deliberately absent from the targets: each board has
    /// its own clock table and mandatory atomic implementation in the
    /// shared PolyASM board ABI.
    pub target: String,

    assembled: bool,
    board: &'static FpgaBoard,
    bodies: Rc<[Body]>,
    code: Rc<[u8]>,
    cycles: u64,
    emitted: usize,
    emitted_records: Vec<EmittedRecord>,
    frame_ceiling: u64,
    linear: &'a mut [u8],
    object: &'a mut [u8],
    opened: Option<u32>,
    opened_at: usize,
    opened_arms: usize,
    private_depth: usize,
    private_slots: BTreeMap<Slot, [Option<u64>; CALL_DEPTH + 1]>,
    emitted_slots: BTreeSet<Slot>,
    position: u32,
    records: u32,
    registers: [u64; REGISTERS],
    retired: u64,
    stack: u64,
}

/// What [`VerilogMachine::opened`] reads a design from: one image, its board
/// and the stack its memory leaves.
struct Opening<'a> {
    /// The board the design is synthesized for.
    board: &'static FpgaBoard,
    /// The image and its memories.
    creating: Creating<'a>,
    /// The private slots the image's bodies name.
    private_slots: BTreeMap<Slot, [Option<u64>; CALL_DEPTH + 1]>,
    /// The top of linear memory, where the guest stack begins.
    stack: u64,
}

impl<const REGISTERS: usize> Default for VerilogMachine<'_, REGISTERS> {
    /// Reads a design under the default policy over zero bytes of image and
    /// memory: it answers what this machine is, and every write into it
    /// stops.
    #[inline]
    fn default() -> Self {
        Self::opened(Opening {
            board: crate::consts::BOARD,
            creating: Creating {
                code: Rc::default(),
                bodies: Rc::default(),
                linear: &mut [],
                object: &mut [],
            },
            private_slots: BTreeMap::new(),
            stack: 0,
        })
    }
}

impl<'a, const REGISTERS: usize>
    TryFrom<(
        &VerilogMachine<'_, REGISTERS>,
        &::polytime_core::ir::Image,
        &'a mut [u8],
        &'a mut [u8],
    )> for VerilogMachine<'a, REGISTERS>
{
    type Error = ::wasm_direct_core::error::Error;

    /// Loads a design under the policy `settings` holds with the record
    /// table of one linked image, its linear memory and the buffer its
    /// Verilog is written into.
    fn try_from(
        (settings, image, linear, object): (
            &VerilogMachine<'_, REGISTERS>,
            &::polytime_core::ir::Image,
            &'a mut [u8],
            &'a mut [u8],
        ),
    ) -> Result<Self> {
        let RecordTable { code, bodies } = RecordTable::of(image)?;
        let options = settings.options();
        for body in &bodies {
            let end = usize::try_from(body.offset)
                .ok()
                .and_then(|start| {
                    start.checked_add(usize::try_from(body.length).ok()?)
                })
                .ok_or_else(|| error!(InvalidInput, "a body overflowed"))?;
            if end > code.len() {
                bail!(InvalidInput, "a body ran past the image")
            }
        }
        if !matches!(options.register_bits, 8 | 16 | 32 | 64) {
            bail!(
                InvalidInput,
                "a design holds a word of eight, sixteen, thirty-two or \
                 sixty-four bits"
            )
        }
        if options.address_bits == 0 || options.address_bits > u64::BITS {
            bail!(
                InvalidInput,
                "a design drives an address of one to sixty-four bits"
            )
        }
        let mut private_slots = BTreeMap::new();
        for body in &bodies {
            let start = usize::try_from(body.offset).map_err(|_| {
                error!(InvalidInput, "body address exceeds the host")
            })?;
            let length = usize::try_from(body.length).map_err(|_| {
                error!(InvalidInput, "body length exceeds the host")
            })?;
            for instruction in
                frames(&code[start..start + length], body.code_size)?
            {
                let required = match instruction.opcode() {
                    Opcode::Bswap16 => 16,
                    Opcode::Bswap32 => 32,
                    Opcode::Bswap64 => 64,
                    _ => 0,
                };
                if options.register_bits < required {
                    bail!(
                        InvalidInput,
                        "byte reversal requires its complete register width"
                    )
                }
                if matches!(
                    instruction.opcode(),
                    Opcode::XSpill64 | Opcode::XRestore64
                ) {
                    if options.register_bits != 64 {
                        bail!(
                            InvalidInput,
                            "private integer slots require a complete 64-bit register file"
                        )
                    }
                    private_slots.insert(
                        fields(instruction, 0)?.slot,
                        [None; CALL_DEPTH + 1],
                    );
                }
            }
        }
        let board = options.board()?;
        let stack = linear_length(linear)?;
        let mut machine = Self::opened(Opening {
            board,
            creating: Creating {
                code: Rc::from(code),
                bodies: Rc::from(bodies),
                linear,
                object,
            },
            private_slots,
            stack,
        });
        machine.identity = settings.identity;
        machine.address_bits = settings.address_bits;
        machine.module_prefix.clone_from(&settings.module_prefix);
        machine.register_bits = settings.register_bits;
        machine.reset_active_high = settings.reset_active_high;
        machine.stack_bytes = settings.stack_bytes;
        machine.target.clone_from(&settings.target);
        Ok(machine)
    }
}

impl<'a, const REGISTERS: usize> VerilogMachine<'a, REGISTERS> {
    /// Reads a design over one image that has written nothing yet.
    fn opened(opening: Opening<'a>) -> Self {
        let Opening {
            board,
            creating:
                Creating {
                    code,
                    bodies,
                    linear,
                    object,
                },
            private_slots,
            stack,
        } = opening;
        Self {
            identity: crate::consts::IDENTITY,
            address_bits: crate::consts::ADDRESS_BITS,
            module_prefix: String::from(crate::consts::MODULE_PREFIX),
            register_bits: crate::consts::REGISTER_BITS,
            reset_active_high: crate::consts::RESET_ACTIVE_HIGH,
            stack_bytes: crate::consts::STACK_BYTES,
            target: String::from(crate::consts::TARGET),
            assembled: false,
            board,
            bodies,
            code,
            cycles: 0,
            emitted: 0,
            emitted_records: Vec::new(),
            frame_ceiling: stack,
            linear,
            object,
            opened: None,
            opened_at: 0,
            opened_arms: 0,
            private_depth: 0,
            private_slots,
            emitted_slots: BTreeSet::new(),
            position: 0,
            records: 0,
            registers: [0; REGISTERS],
            retired: 0,
            stack,
        }
    }

    /// Answers the policy of the design, lent from its fields.
    #[inline]
    fn options(&self) -> VerilogMachineOptions<'_> {
        VerilogMachineOptions {
            address_bits: self.address_bits,
            module_prefix: &self.module_prefix,
            register_bits: self.register_bits,
            reset_active_high: self.reset_active_high,
            stack_bytes: self.stack_bytes,
            target: &self.target,
        }
    }

    /// Answers the Verilog this machine holds.
    #[inline]
    pub fn emitted(&self) -> &[u8] {
        self.object.get(..self.emitted).unwrap_or_default()
    }

    /// Answers the exact FPGA board ABI this design targets.
    #[inline]
    pub const fn board(&self) -> &'static FpgaBoard {
        self.board
    }

    /// Assembles all emitted records into one circuit with shared registers.
    ///
    /// The resulting module exposes `record` and packed `arguments` inputs,
    /// sampled during reset. Direct calls and returns use its bounded return
    /// stack without resetting the callee's arguments.
    pub fn emit_top(&mut self) -> Result<usize> {
        if self.assembled {
            return Ok(self.emitted);
        }
        if self.opened.is_some() {
            bail!(InvalidInput, "a record is still open for emission")
        }
        if self.emitted_records.is_empty() {
            bail!(InvalidInput, "no record is emitted")
        }
        let call_depth = self.emitted_call_depth();
        let fragments = self.object[..self.emitted].to_vec();
        let mut sink = Sink::new(self.object);
        emit::module_open(
            &mut sink,
            emit::ModuleOpening {
                options: &VerilogMachineOptions {
                    address_bits: self.address_bits,
                    module_prefix: &self.module_prefix,
                    register_bits: self.register_bits,
                    reset_active_high: self.reset_active_high,
                    stack_bytes: self.stack_bytes,
                    target: &self.target,
                },
                record: None,
                registers: register_width::<REGISTERS>(),
                stack_top: linear_length(self.linear)?,
                call_depth,
            },
        )?;
        for record in &self.emitted_records {
            sink.sized_decimal(self.address_bits, u64::from(record.record))?;
            sink.text(": begin\ncase (pc)\n")?;
            sink.bytes_of(&fragments[record.arms.clone()])?;
            sink.text("default: begin trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1; end\nendcase\nend\n")?;
        }
        emit::module_close(&mut sink, &self.emitted_slots)?;
        self.emitted = sink.written();
        self.assembled = true;
        Ok(self.emitted)
    }

    fn emitted_call_depth(&self) -> usize {
        use ::polyasm_format::executable::instructions;

        let mut edges = BTreeMap::<u32, BTreeSet<u32>>::new();
        for record in &self.emitted_records {
            let Some(body) = self.bodies.get(record.record.to_usize()) else {
                return CALL_DEPTH;
            };
            let Some(code) = self.code.get(
                body.offset.to_usize()
                    ..body.offset.to_usize() + body.length.to_usize(),
            ) else {
                return CALL_DEPTH;
            };
            let Ok(stream) = instructions(code, body.code_size) else {
                return CALL_DEPTH;
            };
            let calls = edges.entry(record.record).or_default();
            for instruction in stream {
                match instruction.opcode() {
                    Opcode::CallIndirect => return CALL_DEPTH,
                    Opcode::Call
                    | Opcode::Call1
                    | Opcode::Call2
                    | Opcode::Call3
                    | Opcode::Call4
                    | ::polyasm_format::operator_rows!() => {
                        let Some(bytes) =
                            instruction.operands().last_chunk::<4>()
                        else {
                            return CALL_DEPTH;
                        };
                        calls.insert(u32::from_le_bytes(*bytes));
                    }
                    _ => {}
                }
            }
        }
        let mut depths = BTreeMap::<u32, usize>::new();
        while depths.len() < edges.len() {
            let before = depths.len();
            for (&record, calls) in &edges {
                if depths.contains_key(&record) {
                    continue;
                }
                let mut depth = 0;
                for target in calls {
                    let Some(&child) = depths.get(target) else {
                        depth = CALL_DEPTH;
                        break;
                    };
                    depth = depth.max(child.saturating_add(1));
                }
                if depth < CALL_DEPTH {
                    depths.insert(record, depth);
                }
            }
            if depths.len() == before {
                return CALL_DEPTH;
            }
        }
        depths.values().copied().max().unwrap_or(0).max(1)
    }

    /// Writes one arm of the record being emitted.
    fn arm(
        &mut self,
        write: impl FnOnce(
            &mut Sink<'_>,
            &VerilogMachineOptions<'_>,
            u32,
        ) -> Result<()>,
    ) -> Result<()> {
        if self.opened.is_none() {
            bail!(InvalidInput, "no record is open for emission")
        }
        let Self {
            emitted,
            object,
            address_bits,
            module_prefix,
            register_bits,
            reset_active_high,
            stack_bytes,
            target,
            position,
            ..
        } = self;
        let options = &VerilogMachineOptions {
            address_bits: *address_bits,
            module_prefix,
            register_bits: *register_bits,
            reset_active_high: *reset_active_high,
            stack_bytes: *stack_bytes,
            target,
        };
        let Some(room) = object.get_mut(*emitted..) else {
            bail!(StorageFull, "the object buffer is too small")
        };
        let mut sink = Sink::new(room);
        write(&mut sink, options, *position)?;
        *emitted += sink.written();
        *position += 1;
        Ok(())
    }

    /// Answers how many clock cycles the last record took.
    #[inline]
    pub const fn cycles(&self) -> u64 {
        self.cycles
    }

    /// Answers how many instructions the last record retired.
    #[inline]
    pub const fn retired(&self) -> u64 {
        self.retired
    }

    /// Answers what one instruction costs on the board lane it drove.
    fn cost(&self, port: Port) -> u64 {
        if let Port::Copy(count) = port {
            return self.cost(Port::None).saturating_add(
                count
                    .saturating_mul(2)
                    .saturating_mul(self.cost(Port::Memory)),
            );
        }
        if let Port::Frame(count) = port {
            return self.cost(Port::None)
                + u64::try_from(count)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(self.cost(Port::Memory));
        }
        let class = match port {
            Port::None => InstructionClass::Integer,
            Port::Memory => InstructionClass::Memory,
            Port::Atomic => InstructionClass::Atomic,
            Port::Host => InstructionClass::Call,
            Port::Call => InstructionClass::Call,
            Port::Taken => InstructionClass::Control,
            Port::Frame(_) => InstructionClass::Integer,
            Port::Copy(_) => InstructionClass::Integer,
        };
        u64::from(self.board.cycles(class))
    }

    #[inline]
    fn floor(&self) -> Result<u64> {
        let length = linear_length(self.linear)?;
        Ok(length - self.stack_bytes.min(length))
    }

    fn saved_frame(
        &mut self,
        word: u32,
        direction: crate::frame::Direction,
    ) -> Result<usize> {
        use crate::frame::{Direction, Frame};
        let frame = Frame::new(
            ::polyasm_format::saved::extent(word),
            ::polyasm_format::saved::preserved(word),
            REGISTERS,
            self.register_bits,
        )?;
        let floor = self.floor()?;
        let (base, next) = match direction {
            Direction::Reserve => (
                self.stack,
                self.stack
                    .checked_sub(u64::from(frame.extent))
                    .filter(|value| *value >= floor)
                    .ok_or_else(|| {
                        error!(OutOfMemory, "the guest stack ran out")
                    })?,
            ),
            Direction::Release => {
                let next = self
                    .stack
                    .checked_add(u64::from(frame.extent))
                    .filter(|value| *value <= self.frame_ceiling)
                    .ok_or_else(|| {
                        error!(
                            InvalidInput,
                            "the guest freed more than it held"
                        )
                    })?;
                (next, next)
            }
        };
        if base > linear_length(self.linear)? {
            bail!(InvalidInput, "the saved frame leaves linear memory")
        }
        for (ordinal, register) in frame.slots().enumerate() {
            let start = usize::try_from(
                base.checked_sub(frame.offset(ordinal)?).ok_or_else(|| {
                    error!(InvalidData, "a saved slot underflows")
                })?,
            )
            .map_err(|_| error!(InvalidData, "saved slot exceeds the host"))?;
            match direction {
                Direction::Reserve => {
                    let value = self.register(register)?.to_le_bytes();
                    self.linear[start..start + size_of::<u64>()]
                        .copy_from_slice(&value);
                }
                Direction::Release => {
                    let bytes = self.linear[start..start + size_of::<u64>()]
                        .try_into()
                        .map_err(|_| {
                            error!(
                                InvalidData,
                                "saved slot has the wrong width"
                            )
                        })?;
                    self.set_register(register, u64::from_le_bytes(bytes))?;
                }
            }
        }
        self.stack = next;
        Ok(frame.count)
    }

    fn body<'c>(
        code: &'c [u8],
        bodies: &[Body],
        record: u32,
    ) -> Result<(&'c [u8], u32)> {
        let body = usize::try_from(record)
            .ok()
            .and_then(|record| bodies.get(record))
            .ok_or_else(|| error!(NotFound, "no record {record}"))?;
        let Body {
            offset: start,
            length,
            code_size,
        } = *body;
        let (Some(start), Some(length)) =
            (usize::try_from(start).ok(), usize::try_from(length).ok())
        else {
            bail!(InvalidData, "record {record} names a body past the code")
        };
        let window = start
            .checked_add(length)
            .and_then(|end| code.get(start..end))
            .ok_or_else(|| {
                error!(
                    InvalidData,
                    "record {record} names a body past the code"
                )
            })?;
        Ok((window, code_size))
    }

    #[inline]
    fn register(&self, index: Register) -> Result<u64> {
        let value = self
            .registers
            .get(usize::from(index.number()))
            .copied()
            .ok_or_else(|| error!(InvalidInput, "no register {index:?}"))?;
        if Some(index)
            == ::polyasm_format::frame::frames_cell(Opcode::PushFrame)
        {
            return Ok(self.stack);
        }
        Ok(value)
    }

    fn set_register(&mut self, index: Register, value: u64) -> Result<()> {
        *self
            .registers
            .get_mut(usize::from(index.number()))
            .ok_or_else(|| error!(InvalidInput, "no register {index:?}"))? =
            value & bit_mask(self.register_bits);
        if Some(index)
            == ::polyasm_format::frame::frames_cell(Opcode::PushFrame)
        {
            self.stack = value & bit_mask(self.register_bits);
        }
        Ok(())
    }

    /// Answers what the combinational block would drive on `mem_address`.
    fn port_address(&self, fields: Fields) -> Result<usize> {
        let address = self
            .register(fields.regs[1])?
            .wrapping_add(fields.immediate.cast_unsigned())
            & bit_mask(self.address_bits);
        usize::try_from(address).map_err(|_| {
            error!(
                InvalidInput,
                "the guest named an address outside its memory"
            )
        })
    }

    fn port_read(
        &self,
        fields: Fields,
        width: usize,
        order: ByteOrder,
    ) -> Result<u64> {
        let address = self.port_address(fields)?;
        let cell = self
            .linear
            .get(address..address.saturating_add(width))
            .ok_or_else(|| {
                error!(InvalidInput, "the guest addressed past its memory")
            })?;
        let mut value = 0;
        for (index, byte) in cell.iter().enumerate() {
            let place = match order {
                ByteOrder::Little => index,
                ByteOrder::Big => width - index - 1,
            };
            value |= u64::from(*byte) << (place * 8);
        }
        Ok(value)
    }

    fn port_write(
        &mut self,
        fields: Fields,
        width: usize,
        value: u64,
        order: ByteOrder,
    ) -> Result<()> {
        let address = self.port_address(fields)?;
        let cell = self
            .linear
            .get_mut(address..address.saturating_add(width))
            .ok_or_else(|| {
                error!(InvalidInput, "the guest addressed past its memory")
            })?;
        let written = value.to_le_bytes();
        for (index, byte) in cell.iter_mut().enumerate() {
            let place = match order {
                ByteOrder::Little => index,
                ByteOrder::Big => width - index - 1,
            };
            *byte = written[place];
        }
        Ok(())
    }

    /// Performs one indivisible memory step in the software evaluation of
    /// this design.
    fn atomically(&mut self, opcode: Opcode, fields: Fields) -> Result<()> {
        let shape = ::polyasm_format::access::access(opcode)
            .filter(|shape| shape.atomic.is_some())
            .ok_or_else(|| {
                error!(InvalidData, "{opcode:?} names no atomic access")
            })?;
        let operation = shape.atomic.ok_or_else(|| {
            error!(InvalidData, "{opcode:?} names no atomic operation")
        })?;
        let width = usize::from(shape.width.bytes());
        let bits = shape.width.bits();
        if bits > self.register_bits {
            bail!(
                Unsupported,
                "a {}-bit design falls short of {bits}-bit {opcode:?}",
                self.register_bits
            )
        }
        let order = shape.order.unwrap_or(ByteOrder::Little);
        let old = self.port_read(fields, width, order)? & bit_mask(bits);
        match operation {
            AtomicOperation::Load => {
                if !matches!(shape.direction, MemoryDirection::Read) {
                    bail!(
                        InvalidData,
                        "{opcode:?} lies outside the atomic loads"
                    )
                }
                self.set_register(fields.regs[0], old)?;
            }
            AtomicOperation::Store => {
                if !matches!(shape.direction, MemoryDirection::Write) {
                    bail!(
                        InvalidData,
                        "{opcode:?} lies outside the atomic stores"
                    )
                }
                let operand = self.register(fields.regs[2])? & bit_mask(bits);
                self.port_write(fields, width, operand, order)?;
            }
            operation => {
                if !matches!(shape.direction, MemoryDirection::ReadModifyWrite)
                {
                    bail!(
                        InvalidData,
                        "{opcode:?} lies outside the atomic updates"
                    )
                }
                let into = self.register(fields.regs[0])? & bit_mask(bits);
                let operand = self.register(fields.regs[2])? & bit_mask(bits);
                let written = match operation {
                    AtomicOperation::CompareAndSwap => {
                        if old == into {
                            operand
                        } else {
                            old
                        }
                    }
                    AtomicOperation::Add => old.wrapping_add(operand),
                    AtomicOperation::Sub => old.wrapping_sub(operand),
                    AtomicOperation::And => old & operand,
                    AtomicOperation::Nand => !(old & operand),
                    AtomicOperation::Or => old | operand,
                    AtomicOperation::Xor => old ^ operand,
                    AtomicOperation::Exchange => operand,
                    AtomicOperation::SignedMin => {
                        if signed(old, bits) < signed(operand, bits) {
                            old
                        } else {
                            operand
                        }
                    }
                    AtomicOperation::SignedMax => {
                        if signed(old, bits) > signed(operand, bits) {
                            old
                        } else {
                            operand
                        }
                    }
                    AtomicOperation::UnsignedMin => old.min(operand),
                    AtomicOperation::UnsignedMax => old.max(operand),
                    AtomicOperation::Load | AtomicOperation::Store => {
                        bail!(InvalidData, "{opcode:?} has the wrong direction")
                    }
                } & bit_mask(bits);
                self.port_write(fields, width, written, order)?;
                self.set_register(fields.regs[0], old)?;
            }
        }
        Ok(())
    }

    /// Drives the host handshake the way the emitted design drives it.
    fn handshake(&mut self, fields: Fields) -> Result<()> {
        let id = u8::try_from(fields.aux)
            .map_err(|_| error!(Unsupported, "no host call {}", fields.aux))?;
        let descriptor = syscall::by_id(id)
            .ok_or_else(|| error!(Unsupported, "no host call {id}"))?;
        let mut arguments = [0; HOST_CALL_WIDTH];
        let taken = descriptor.params().len();
        for index in 0..taken {
            let Some(slot) = arguments.get_mut(index) else {
                bail!(InvalidInput, "a host call names more arguments than fit")
            };
            *slot = self.register(register_number(index)?)?;
        }
        let mut answers = [0; HOST_CALL_WIDTH];
        let given = descriptor.returns().len();
        let (Some(carried), Some(room)) =
            (arguments.get(..taken), answers.get_mut(..given))
        else {
            bail!(InvalidInput, "a host call names more values than it holds")
        };
        let answered = Environment::call(
            self,
            Calling {
                ordinal: u32::from(id),
                arguments: carried,
                answers: room,
            },
        )?;
        for (index, answer) in answers.iter().take(answered).enumerate() {
            self.set_register(register_number(index)?, *answer)?;
        }
        Ok(())
    }

    /// Evaluates one clock edge of the emitted always-block.
    fn edge(
        &mut self,
        frame: Instruction<'_>,
        pc: u32,
        next: u32,
    ) -> Result<(Edge, Port)> {
        let fields = fields(frame, pc)?;
        let [first, second, third, fourth] = fields.regs;
        let taken = |taken: bool| {
            if taken {
                (Edge::Pc(fields.target), Port::Taken)
            } else {
                (Edge::Pc(next), Port::None)
            }
        };
        match frame.opcode() {
            Opcode::MemoryCopy => {
                let count = self.register(third)?;
                if count != 0 {
                    let from = self.register(second)?;
                    let to = self.register(first)?;
                    let length = linear_length(self.linear)?;
                    if [from, to].into_iter().any(|base| {
                        base.checked_add(count).is_none_or(|end| end > length)
                    }) {
                        bail!(
                            InvalidInput,
                            "a counted copy leaves linear memory"
                        )
                    }
                    for offset in 0..count {
                        let source =
                            usize::try_from(from + offset).map_err(|_| {
                                error!(
                                    InvalidInput,
                                    "copy source exceeds the host"
                                )
                            })?;
                        let destination = usize::try_from(to + offset)
                            .map_err(|_| {
                                error!(
                                    InvalidInput,
                                    "copy destination exceeds the host"
                                )
                            })?;
                        self.linear[destination] = self.linear[source];
                    }
                }
                Ok((Edge::Pc(next), Port::Copy(count)))
            }
            Opcode::BrTable32 => Ok((
                Edge::Pc(crate::decode::table(
                    frame,
                    pc,
                    u32::try_from(self.register(first)? & u64::from(u32::MAX))
                        .map_err(|_| {
                            error!(
                                InvalidData,
                                "a jump-table index exceeds its low word"
                            )
                        })?,
                )?),
                Port::Taken,
            )),
            Opcode::Nop => Ok((Edge::Pc(next), Port::None)),
            Opcode::Ret => {
                let answered = self.register(RESULT_REGISTER)?;
                let [first, second, third, fourth, ..] = answered.to_le_bytes();
                Ok((
                    Edge::Return {
                        status: u32::from_le_bytes([
                            first, second, third, fourth,
                        ]),
                    },
                    Port::None,
                ))
            }
            Opcode::Trap => bail!(Interrupted, "the record trapped"),
            Opcode::AtomicFence => Ok((Edge::Pc(next), Port::Atomic)),
            Opcode::Xzero => {
                self.set_register(first, 0)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xone => {
                self.set_register(first, 1)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xpcadd => {
                self.set_register(first, fields.immediate.cast_unsigned())?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Bswap16 => {
                let source = self.register(second)?;
                self.set_register(
                    first,
                    ((source & 0xff) << 8) | ((source >> 8) & 0xff),
                )?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::XSpill64 => {
                let value = self.register(first)?;
                let slot = self
                    .private_slots
                    .get_mut(&fields.slot)
                    .ok_or_else(|| {
                        error!(
                            InvalidData,
                            "the instruction names no private slot"
                        )
                    })?;
                slot[self.private_depth] = Some(value);
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::XRestore64 => {
                let answer = self.private_slots.get(&fields.slot).and_then(|values| values[self.private_depth]).ok_or_else(|| error!(InvalidData, "the private slot has no reaching spill in this invocation"))?;
                self.set_register(first, answer)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xmov => {
                let value = self.register(second)?;
                self.set_register(first, value)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64 => {
                self.set_register(first, fields.immediate.cast_unsigned())?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xadd64U32 => {
                let value =
                    self.register(second)?.wrapping_add(u64::from(fields.aux));
                self.set_register(first, value)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xsub64U32 => {
                let value =
                    self.register(second)?.wrapping_sub(u64::from(fields.aux));
                self.set_register(first, value)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xadd64 => {
                let value =
                    self.register(second)?.wrapping_add(self.register(third)?);
                self.set_register(first, value)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xult64 => {
                let value =
                    u64::from(self.register(second)? < self.register(third)?);
                self.set_register(first, value)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Jump => Ok((Edge::Pc(fields.target), Port::Taken)),
            opcode @ (Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | ::polyasm_format::operator_rows!()) => {
                let count = match opcode {
                    Opcode::Call => 0,
                    Opcode::Call1 | ::polyasm_format::operator_rows!() => 1,
                    Opcode::Call2 => 2,
                    Opcode::Call3 => 3,
                    Opcode::Call4 => 4,
                    _ => unreachable!(),
                };
                let mut arguments = [0_u64; 4];
                for (value, source) in
                    arguments.iter_mut().zip(fields.regs).take(count)
                {
                    *value = self.register(source)?;
                }
                for (destination, value) in
                    Register::EVERY.into_iter().zip(arguments).take(count)
                {
                    self.set_register(destination, value)?;
                }
                Ok((
                    Edge::Call {
                        record: fields.record,
                    },
                    Port::Call,
                ))
            }
            Opcode::PushFrameSave => {
                let count = self.saved_frame(
                    fields.aux,
                    crate::frame::Direction::Reserve,
                )?;
                Ok((Edge::Pc(next), Port::Frame(count)))
            }
            Opcode::PopFrameRestore => {
                let count = self.saved_frame(
                    fields.aux,
                    crate::frame::Direction::Release,
                )?;
                Ok((Edge::Pc(next), Port::Frame(count)))
            }
            row @ (Opcode::StackAlloc32 | Opcode::PushFrame) => {
                let floor = self.floor()?;
                self.stack = self
                    .stack
                    .checked_sub(u64::from(select::framed(fields.aux, row)))
                    .filter(|stack| *stack >= floor)
                    .ok_or_else(|| {
                        error!(OutOfMemory, "the guest stack ran out")
                    })?;
                Ok((Edge::Pc(next), Port::None))
            }
            row @ (Opcode::StackFree32 | Opcode::PopFrame) => {
                let ceiling = self.frame_ceiling;
                self.stack = self
                    .stack
                    .checked_add(u64::from(select::framed(fields.aux, row)))
                    .filter(|stack| *stack <= ceiling)
                    .ok_or_else(|| {
                        error!(
                            InvalidInput,
                            "the guest freed more than it held"
                        )
                    })?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::XmovFp => {
                let stack = self.stack;
                self.set_register(first, stack)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::CallIndirectHost => {
                self.handshake(fields)?;
                Ok((Edge::Pc(next), Port::Host))
            }
            Opcode::EpipeRunHost => {
                bail!(
                    Unsupported,
                    "this design has no host-owned ePipe execution unit"
                )
            }
            Opcode::RuntimeWorkRead => {
                bail!(Unsupported, "this design has no runtime-work reader")
            }
            Opcode::RuntimeWorkAbort => {
                bail!(Unsupported, "this design has no runtime-work abort unit")
            }
            Opcode::RuntimeWorkWake => {
                bail!(Unsupported, "this design has no runtime-work wake unit")
            }
            Opcode::RuntimeWorkWakeCurrent => {
                bail!(Unsupported, "this design has no current-work wake unit")
            }
            opcode @ (Opcode::Xadd32UoverflowTrap
            | Opcode::Xadd64UoverflowTrap) => {
                let left = self.register(second)?;
                let right = self.register(third)?;
                let Some(at) = width(opcode) else {
                    bail!(InvalidData, "{opcode:?} names no arithmetic width")
                };
                let (answer, overflowed) = match at {
                    Width::Sixteen => bail!(
                        InvalidData,
                        "no 16-bit overflowing add is registered"
                    ),
                    Width::Low => {
                        let left = u32::try_from(at.narrowed(left))
                            .unwrap_or_default();
                        let right = u32::try_from(at.narrowed(right))
                            .unwrap_or_default();
                        let (answer, overflowed) = left.overflowing_add(right);
                        (u64::from(answer), overflowed)
                    }
                    Width::Whole => left.overflowing_add(right),
                };
                if overflowed {
                    bail!(Interrupted, "{opcode:?} overflowed")
                }
                self.set_register(first, answer)?;
                Ok((Edge::Pc(next), Port::None))
            }
            opcode
            @ (Opcode::XaddBrIfXneq32I32 | Opcode::XaddBrIfXneq64I32) => {
                let current = self.register(first)?;
                let Some(at) = width(opcode) else {
                    bail!(InvalidData, "{opcode:?} names no arithmetic width")
                };
                let answer = at.answered(at.narrowed(current).wrapping_add(
                    at.narrowed(fields.immediate.cast_unsigned()),
                ));
                self.set_register(first, answer)?;
                Ok(taken(answer != u64::from(fields.aux)))
            }
            Opcode::Xacc32U32 => {
                let current = self.register(first)?;
                let low = u32::try_from(current & u64::from(u32::MAX))
                    .unwrap_or_default()
                    .wrapping_add(fields.aux);
                let answer = (current & (u64::from(u32::MAX) << u32::BITS))
                    | u64::from(low);
                self.set_register(first, answer)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xacc64U32 => {
                let answer =
                    self.register(first)?.wrapping_add(u64::from(fields.aux));
                self.set_register(first, answer)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xand32U32 => {
                let current = self.register(first)?;
                let answer = (current & (u64::from(u32::MAX) << u32::BITS))
                    | ((current & u64::from(u32::MAX)) & u64::from(fields.aux));
                self.set_register(first, answer)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xand64U32 => {
                let answer = self.register(first)? & u64::from(fields.aux);
                self.set_register(first, answer)?;
                Ok((Edge::Pc(next), Port::None))
            }
            opcode => {
                if ::polyasm_format::access::access(opcode)
                    .is_some_and(|shape| shape.atomic.is_some())
                {
                    self.atomically(opcode, fields)?;
                    return Ok((Edge::Pc(next), Port::Atomic));
                }
                if let Some(shape) = access(opcode) {
                    let width = usize::try_from(shape.width).map_err(|_| {
                        error!(InvalidInput, "an access is wider than memory")
                    })?;
                    if shape.load {
                        let read =
                            self.port_read(fields, width, ByteOrder::Little)?;
                        self.set_register(
                            first,
                            widen(read, shape.width * 8, shape.signed),
                        )?;
                    } else {
                        let value = self.register(first)?;
                        self.port_write(
                            fields,
                            width,
                            value,
                            ByteOrder::Little,
                        )?;
                    }
                    return Ok((Edge::Pc(next), Port::Memory));
                }
                if let Some(shape) = comparison(opcode) {
                    let left = self.register(first)?;
                    let right = match shape.right {
                        Right::Second => self.register(second)?,
                        Right::Immediate => fields.immediate.cast_unsigned(),
                        Right::Zero => 0,
                    };
                    return Ok(taken(relates(shape, left, right)));
                }
                let folded = match opcode.operand_layout() {
                    OperandLayout::TwoRegisters => None,
                    OperandLayout::PackedU6 => Some(u64::from(fields.aux)),
                    OperandLayout::TwoRegistersI8
                    | OperandLayout::TwoRegistersU8
                    | OperandLayout::TwoRegistersU32 => Some(
                        select::folded(fields.immediate, fields.aux, opcode)?
                            .cast_unsigned(),
                    ),
                    _ => Some(self.register(third)?),
                };
                let accumulated = match opcode.operand_layout() {
                    OperandLayout::AccumulateRegisters
                    | OperandLayout::SelectRegisters => {
                        Some(self.register(fourth)?)
                    }
                    _ => None,
                };
                if let Some(answer) = emit::performed(
                    opcode,
                    self.register(second)?,
                    folded,
                    accumulated,
                )? {
                    self.set_register(first, answer)?;
                    return Ok((Edge::Pc(next), Port::None));
                }
                bail!(Unsupported, "this design has no {opcode:?}")
            }
        }
    }
}

/// Answers one narrow value widened into the whole register word.
///
/// The design widens on the wire the load answers on, so the software
/// evaluation of it widens here, once, for every site that reads one.
const fn widen(value: u64, bits: u32, signed: bool) -> u64 {
    if bits >= u64::BITS {
        return value;
    }
    let slack = u64::BITS - bits;
    if signed {
        ((value << slack).cast_signed() >> slack).cast_unsigned()
    } else {
        value & ((1 << bits) - 1)
    }
}

/// Answers the low-bit mask one memory width occupies.
#[inline]
const fn bit_mask(bits: u32) -> u64 {
    if bits >= u64::BITS {
        u64::MAX
    } else {
        (1_u64 << bits) - 1
    }
}

/// Reads a width-bounded integer through its own sign bit.
#[inline]
const fn signed(value: u64, bits: u32) -> i64 {
    widen(value, bits, true).cast_signed()
}

/// Answers whether one comparison holds of two register words.
///
/// The width and the signedness are the tag's rather than the file's, so a
/// thirty-two-bit comparison reads the low half of both operands and a signed
/// one reads both of them through their own top bit, which is exactly what the
/// comparator the emitter writes does.
const fn relates(shape: Comparison, left: u64, right: u64) -> bool {
    let left = widen(left, shape.bits, shape.signed);
    let right = widen(right, shape.bits, shape.signed);
    if shape.signed {
        let (left, right) = (left.cast_signed(), right.cast_signed());
        match shape.relation {
            Relation::Equal | Relation::Zero => left == right,
            Relation::Greater => left > right,
            Relation::GreaterOrEqual => left >= right,
            Relation::Less => left < right,
            Relation::LessOrEqual => left <= right,
            Relation::NotEqual | Relation::NotZero => left != right,
        }
    } else {
        match shape.relation {
            Relation::Equal | Relation::Zero => left == right,
            Relation::Greater => left > right,
            Relation::GreaterOrEqual => left >= right,
            Relation::Less => left < right,
            Relation::LessOrEqual => left <= right,
            Relation::NotEqual | Relation::NotZero => left != right,
        }
    }
}

impl<const REGISTERS: usize> Environment for VerilogMachine<'_, REGISTERS> {
    /// Answers what this design takes.
    ///
    /// The preset for a synthesized design is the starting point and every
    /// correction below is one this emitter earns: it spells a divide as one
    /// arm, it has no fused compare-and-branch because a transfer here reads
    /// a register a comparison answers into ahead of it, and its file is as
    /// wide as the parameter it is built with, and no other design's width
    /// stands in for it.
    ///
    /// The timing is the design's one opinion about itself. It is the selected
    /// board's immutable cycle table, which is also what the emitted state
    /// machine and [`VerilogMachine::cycles`] consume.
    fn capabilities(&self) -> Capabilities {
        let scalar = u32::from(self.board.cycles(InstructionClass::Integer));
        let memory = u32::from(self.board.cycles(InstructionClass::Memory));
        let atomic = u32::from(self.board.cycles(InstructionClass::Atomic));
        let control = u32::from(self.board.cycles(InstructionClass::Control));
        let call = u32::from(self.board.cycles(InstructionClass::Call));
        Capabilities {
            context: Context::None,
            requires: crate::consts::REQUIRES,
            design: Some(VerilogDesign {
                address_bits: self.address_bits,
                data_bits: self.register_bits,
                memory_latency: memory.saturating_sub(1),
                reset_low: !self.reset_active_high,
                clock_period_ps: Some(clock_period_ps(self.board.clock_hz())),
                ..Capabilities::VERILOG.design.unwrap_or_default()
            }),
            held_registers: NonZeroU32::new(register_width::<REGISTERS>()),
            instructions: Capabilities::VERILOG
                .instructions
                .difference(Available::FUSED_BRANCH)
                .union(Available::INTEGER_DIVIDE)
                .union(Available::ATOMIC),
            ordering: MemoryOrdering::Sequential,
            pointer_width: if self.address_bits > 32 {
                PointerWidth::Bits64
            } else {
                PointerWidth::Bits32
            },
            timing: Some(Timing {
                call,
                divide: scalar,
                host: call,
                load: memory,
                multiply: scalar,
                scalar,
                store: memory,
                atomic,
                taken_branch: control.saturating_sub(scalar),
                ..Capabilities::VERILOG.timing.unwrap_or_default()
            }),
            word_bytes: self.register_bits / u8::BITS,
            ..Capabilities::VERILOG
        }
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        if let Some(register) =
            ::polyasm_format::frame::frames_cell(Opcode::PushFrame)
            && let Some(value) =
                self.registers.get_mut(usize::from(register.number()))
        {
            *value = self.stack;
        }
        &mut self.registers
    }

    fn enter(&mut self, record: u32) -> Result<u32> {
        ::wasm_direct_core::tracing::debug!(record, "starting a record");

        let mut current_record = record;
        let code = Rc::clone(&self.code);
        let bodies = Rc::clone(&self.bodies);
        let (mut body, mut code_size) =
            Self::body(&code, &bodies, current_record)?;
        self.cycles = 0;
        let register_mask = bit_mask(self.register_bits);
        for register in &mut self.registers {
            *register &= register_mask;
        }
        self.retired = 0;
        self.private_depth = 0;
        for values in self.private_slots.values_mut() {
            values.fill(None);
        }
        self.stack = linear_length(self.linear)?;
        self.frame_ceiling = self.stack;
        let mut depth = 0_usize;
        let mut suspended = [Suspended::EMPTY; CALL_DEPTH];
        let mut cursor = frames(body, code_size)?;
        let mut pc: u32 = 0;
        loop {
            let frame = cursor.next().ok_or_else(|| {
                error!(
                    InvalidData,
                    "record {current_record} ran off its own end"
                )
            })?;
            let next = pc.checked_add(u32::from(frame.advance())).ok_or_else(
                || {
                    error!(
                        InvalidData,
                        "record {current_record} outran its counter"
                    )
                },
            )?;
            let (edge, port) = self.edge(frame, pc, next)?;
            self.cycles = self.cycles.saturating_add(self.cost(port));
            self.retired += 1;
            match edge {
                Edge::Return { status } => {
                    if depth == 0 {
                        return Ok(status);
                    }
                    for values in self.private_slots.values_mut() {
                        values[depth] = None;
                    }
                    depth -= 1;
                    self.private_depth = depth;
                    let resumed = suspended[depth];
                    current_record = resumed.record;
                    (body, code_size) =
                        Self::body(&code, &bodies, current_record)?;
                    cursor = seek(body, code_size, resumed.pc)?;
                    pc = resumed.pc;
                    self.stack = resumed.stack;
                    self.frame_ceiling = resumed.ceiling;
                }
                Edge::Call { record } => {
                    let Some(slot) = suspended.get_mut(depth) else {
                        bail!(
                            OutOfMemory,
                            "a call reached deeper than {CALL_DEPTH} records"
                        )
                    };
                    *slot = Suspended {
                        record: current_record,
                        pc: next,
                        stack: self.stack,
                        ceiling: self.frame_ceiling,
                    };
                    depth += 1;
                    self.private_depth = depth;
                    for values in self.private_slots.values_mut() {
                        values[depth] = None;
                    }
                    self.frame_ceiling = self.stack;
                    current_record = record;
                    (body, code_size) =
                        Self::body(&code, &bodies, current_record)?;
                    cursor = frames(body, code_size)?;
                    pc = 0;
                }
                Edge::Pc(target) => {
                    if target != next {
                        cursor = seek(body, code_size, target)?;
                    }
                    pc = target;
                }
            }
        }
    }

    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        let Calling {
            ordinal,
            arguments,
            answers,
        } = calling;
        let id = u8::try_from(ordinal)
            .map_err(|_| error!(Unsupported, "no host call {ordinal}"))?;
        let descriptor = syscall::by_id(id)
            .ok_or_else(|| error!(Unsupported, "no host call {ordinal}"))?;
        if arguments.len() != descriptor.params().len() {
            bail!(
                InvalidInput,
                "{} takes {} arguments",
                descriptor.name(),
                descriptor.params().len()
            )
        }
        if answers.len() < descriptor.returns().len() {
            bail!(
                InvalidInput,
                "{} answers {} values",
                descriptor.name(),
                descriptor.returns().len()
            )
        }
        match descriptor.id() {
            Id::TimeSleepRaw => {
                answers[0] = 0;
                Ok(1)
            }
            id => bail!(Unsupported, "this design serves no {id:?}"),
        }
    }
}

impl<const REGISTERS: usize> Emitter for VerilogMachine<'_, REGISTERS> {
    type Emit = Selected;

    const REGISTERS: usize = REGISTERS;

    crate::rtl::branch!(
        emit_BrIf,
        BrIf,
        condition,
        zero(condition),
        64,
        false,
        " != "
    );

    crate::rtl::branch!(
        emit_BrIfNot,
        BrIfNot,
        condition,
        zero(condition),
        64,
        false,
        " == "
    );

    crate::rtl::branch!(
        emit_BrIfXeq32,
        BrIfXeq32,
        lhs,
        register(rhs),
        32,
        false,
        " == "
    );

    crate::rtl::branch!(
        emit_BrIfXneq32,
        BrIfXneq32,
        lhs,
        register(rhs),
        32,
        false,
        " != "
    );

    crate::rtl::branch!(
        emit_BrIfXslt32,
        BrIfXslt32,
        lhs,
        register(rhs),
        32,
        true,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXslteq32,
        BrIfXslteq32,
        lhs,
        register(rhs),
        32,
        true,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXult32,
        BrIfXult32,
        lhs,
        register(rhs),
        32,
        false,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXulteq32,
        BrIfXulteq32,
        lhs,
        register(rhs),
        32,
        false,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXeq64,
        BrIfXeq64,
        lhs,
        register(rhs),
        64,
        false,
        " == "
    );

    crate::rtl::branch!(
        emit_BrIfXneq64,
        BrIfXneq64,
        lhs,
        register(rhs),
        64,
        false,
        " != "
    );

    crate::rtl::branch!(
        emit_BrIfXslt64,
        BrIfXslt64,
        lhs,
        register(rhs),
        64,
        true,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXslteq64,
        BrIfXslteq64,
        lhs,
        register(rhs),
        64,
        true,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXult64,
        BrIfXult64,
        lhs,
        register(rhs),
        64,
        false,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXulteq64,
        BrIfXulteq64,
        lhs,
        register(rhs),
        64,
        false,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXeq32I8,
        BrIfXeq32I8,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " == "
    );

    crate::rtl::branch!(
        emit_BrIfXeq32I32,
        BrIfXeq32I32,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " == "
    );

    crate::rtl::branch!(
        emit_BrIfXneq32I8,
        BrIfXneq32I8,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " != "
    );

    crate::rtl::branch!(
        emit_BrIfXneq32I32,
        BrIfXneq32I32,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " != "
    );

    crate::rtl::branch!(
        emit_BrIfXslt32I8,
        BrIfXslt32I8,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXslt32I32,
        BrIfXslt32I32,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXsgt32I8,
        BrIfXsgt32I8,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXsgt32I32,
        BrIfXsgt32I32,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXslteq32I8,
        BrIfXslteq32I8,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXslteq32I32,
        BrIfXslteq32I32,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXsgteq32I8,
        BrIfXsgteq32I8,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " >= "
    );

    crate::rtl::branch!(
        emit_BrIfXsgteq32I32,
        BrIfXsgteq32I32,
        lhs,
        signed_constant(rhs),
        32,
        true,
        " >= "
    );

    crate::rtl::branch!(
        emit_BrIfXult32U8,
        BrIfXult32U8,
        lhs,
        constant(rhs),
        32,
        false,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXult32U32,
        BrIfXult32U32,
        lhs,
        constant(rhs),
        32,
        false,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXulteq32U8,
        BrIfXulteq32U8,
        lhs,
        constant(rhs),
        32,
        false,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXulteq32U32,
        BrIfXulteq32U32,
        lhs,
        constant(rhs),
        32,
        false,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXugt32U8,
        BrIfXugt32U8,
        lhs,
        constant(rhs),
        32,
        false,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXugt32U32,
        BrIfXugt32U32,
        lhs,
        constant(rhs),
        32,
        false,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXugteq32U8,
        BrIfXugteq32U8,
        lhs,
        constant(rhs),
        32,
        false,
        " >= "
    );

    crate::rtl::branch!(
        emit_BrIfXugteq32U32,
        BrIfXugteq32U32,
        lhs,
        constant(rhs),
        32,
        false,
        " >= "
    );

    crate::rtl::branch!(
        emit_BrIfXeq64I8,
        BrIfXeq64I8,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " == "
    );

    crate::rtl::branch!(
        emit_BrIfXeq64I32,
        BrIfXeq64I32,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " == "
    );

    crate::rtl::branch!(
        emit_BrIfXneq64I8,
        BrIfXneq64I8,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " != "
    );

    crate::rtl::branch!(
        emit_BrIfXneq64I32,
        BrIfXneq64I32,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " != "
    );

    crate::rtl::branch!(
        emit_BrIfXslt64I8,
        BrIfXslt64I8,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXslt64I32,
        BrIfXslt64I32,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXsgt64I8,
        BrIfXsgt64I8,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXsgt64I32,
        BrIfXsgt64I32,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXslteq64I8,
        BrIfXslteq64I8,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXslteq64I32,
        BrIfXslteq64I32,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXsgteq64I8,
        BrIfXsgteq64I8,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " >= "
    );

    crate::rtl::branch!(
        emit_BrIfXsgteq64I32,
        BrIfXsgteq64I32,
        lhs,
        signed_constant(rhs),
        64,
        true,
        " >= "
    );

    crate::rtl::branch!(
        emit_BrIfXult64U8,
        BrIfXult64U8,
        lhs,
        constant(rhs),
        64,
        false,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXult64U32,
        BrIfXult64U32,
        lhs,
        constant(rhs),
        64,
        false,
        " < "
    );

    crate::rtl::branch!(
        emit_BrIfXulteq64U8,
        BrIfXulteq64U8,
        lhs,
        constant(rhs),
        64,
        false,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXulteq64U32,
        BrIfXulteq64U32,
        lhs,
        constant(rhs),
        64,
        false,
        " <= "
    );

    crate::rtl::branch!(
        emit_BrIfXugt64U8,
        BrIfXugt64U8,
        lhs,
        constant(rhs),
        64,
        false,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXugt64U32,
        BrIfXugt64U32,
        lhs,
        constant(rhs),
        64,
        false,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXugteq64U8,
        BrIfXugteq64U8,
        lhs,
        constant(rhs),
        64,
        false,
        " >= "
    );

    crate::rtl::branch!(
        emit_BrIfXugteq64U32,
        BrIfXugteq64U32,
        lhs,
        constant(rhs),
        64,
        false,
        " >= "
    );

    crate::rtl::assignment!(
        emit_Xmov,
        Xmov,
        [into, from],
        |operands, sink, options| {
            sink.register(operands.from.register)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xzero,
        Xzero,
        [into],
        |operands, sink, options| {
            crate::rtl::constant(sink, 0, options.register_bits, false)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xone,
        Xone,
        [into],
        |operands, sink, options| {
            crate::rtl::constant(sink, 1, options.register_bits, false)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xconst8,
        Xconst8,
        [into],
        |operands, sink, options| {
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
        }
    );

    crate::rtl::assignment!(
        emit_Xconst16,
        Xconst16,
        [into],
        |operands, sink, options| {
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
        }
    );

    crate::rtl::assignment!(
        emit_Xconst32,
        Xconst32,
        [into],
        |operands, sink, options| {
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
        }
    );

    crate::rtl::assignment!(
        emit_Xconst64,
        Xconst64,
        [into],
        |operands, sink, options| {
            crate::rtl::constant(
                sink,
                operands.immediate,
                options.register_bits,
                false,
            )?;
        }
    );

    crate::rtl::assignment!(
        emit_Xadd32,
        Xadd32,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xadd32U8,
        Xadd32U8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xadd32U32,
        Xadd32U32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xadd64,
        Xadd64,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xadd64U8,
        Xadd64U8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xadd64U32,
        Xadd64U32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmadd32,
        Xmadd32,
        [into, lhs, rhs, addend],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" * ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::register(
                sink,
                operands.addend.register,
                32,
                64,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmadd64,
        Xmadd64,
        [into, lhs, rhs, addend],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" * ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::register(
                sink,
                operands.addend.register,
                64,
                64,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xsub32,
        Xsub32,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" - ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xsub32U8,
        Xsub32U8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" - ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xsub32U32,
        Xsub32U32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" - ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xsub64,
        Xsub64,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" - ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xsub64U8,
        Xsub64U8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" - ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xsub64U32,
        Xsub64U32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" - ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_XMul32,
        XMul32,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" * ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmul32S8,
        Xmul32S8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" * ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmul32S32,
        Xmul32S32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" * ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate.cast_signed()),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XMul64,
        XMul64,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" * ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmul64S8,
        Xmul64S8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" * ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmul64S32,
        Xmul64S32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" * ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate.cast_signed()),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xctz32,
        Xctz32,
        [into, from],
        |operands, sink, options| {
            sink.text("(")?;
            for bit in 0..32u32 {
                sink.register(operands.from.register)?;
                sink.text("[")?;
                sink.decimal(u64::from(bit))?;
                sink.text("] ? ")?;
                sink.decimal(u64::from(bit))?;
                sink.text(" : ")?;
            }
            sink.decimal(32)?;
            sink.text(")")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xctz64,
        Xctz64,
        [into, from],
        |operands, sink, options| {
            sink.text("(")?;
            for bit in 0..64u32 {
                sink.register(operands.from.register)?;
                sink.text("[")?;
                sink.decimal(u64::from(bit))?;
                sink.text("] ? ")?;
                sink.decimal(u64::from(bit))?;
                sink.text(" : ")?;
            }
            sink.decimal(64)?;
            sink.text(")")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xclz32,
        Xclz32,
        [into, from],
        |operands, sink, options| {
            sink.text("(")?;
            for bit in 0..32u32 {
                sink.register(operands.from.register)?;
                sink.text("[")?;
                sink.decimal(u64::from(32 - bit - 1))?;
                sink.text("] ? ")?;
                sink.decimal(u64::from(bit))?;
                sink.text(" : ")?;
            }
            sink.decimal(32)?;
            sink.text(")")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xclz64,
        Xclz64,
        [into, from],
        |operands, sink, options| {
            sink.text("(")?;
            for bit in 0..64u32 {
                sink.register(operands.from.register)?;
                sink.text("[")?;
                sink.decimal(u64::from(64 - bit - 1))?;
                sink.text("] ? ")?;
                sink.decimal(u64::from(bit))?;
                sink.text(" : ")?;
            }
            sink.decimal(64)?;
            sink.text(")")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xpopcnt32,
        Xpopcnt32,
        [into, from],
        |operands, sink, options| {
            sink.text("(")?;
            for bit in 0..32u32 {
                if bit != 0 {
                    sink.text(" + ")?;
                }
                sink.register(operands.from.register)?;
                sink.text("[")?;
                sink.decimal(u64::from(bit))?;
                sink.text("]")?;
            }
            sink.text(")")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xpopcnt64,
        Xpopcnt64,
        [into, from],
        |operands, sink, options| {
            sink.text("(")?;
            for bit in 0..64u32 {
                if bit != 0 {
                    sink.text(" + ")?;
                }
                sink.register(operands.from.register)?;
                sink.text("[")?;
                sink.decimal(u64::from(bit))?;
                sink.text("]")?;
            }
            sink.text(")")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xrotl32,
        Xrotl32,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" << ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[4:0]")?;
            sink.text(") | (")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" >> ")?;
            sink.text("(32 - ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[4:0]")?;
            sink.text("))")?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xrotl64,
        Xrotl64,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" << ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[5:0]")?;
            sink.text(") | (")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" >> ")?;
            sink.text("(64 - ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[5:0]")?;
            sink.text("))")?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xrotr32,
        Xrotr32,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" >> ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[4:0]")?;
            sink.text(") | (")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" << ")?;
            sink.text("(32 - ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[4:0]")?;
            sink.text("))")?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xrotr64,
        Xrotr64,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" >> ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[5:0]")?;
            sink.text(") | (")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" << ")?;
            sink.text("(64 - ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[5:0]")?;
            sink.text("))")?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshl32,
        Xshl32,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" << ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[4:0]")?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshr32S,
        Xshr32S,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, true)?;
            sink.text(" >>> ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[4:0]")?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshr32U,
        Xshr32U,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" >> ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[4:0]")?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshl64,
        Xshl64,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" << ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[5:0]")?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshr64S,
        Xshr64S,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, true)?;
            sink.text(" >>> ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[5:0]")?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshr64U,
        Xshr64U,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" >> ")?;
            sink.register(operands.rhs.register)?;
            sink.text("[5:0]")?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshl32U6,
        Xshl32U6,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" << ")?;
            sink.sized_decimal(5, i64::from(operands.by).cast_unsigned() & 31)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshr32SU6,
        Xshr32SU6,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, true)?;
            sink.text(" >>> ")?;
            sink.sized_decimal(5, i64::from(operands.by).cast_unsigned() & 31)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshr32UU6,
        Xshr32UU6,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" >> ")?;
            sink.sized_decimal(5, i64::from(operands.by).cast_unsigned() & 31)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshl64U6,
        Xshl64U6,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" << ")?;
            sink.sized_decimal(6, i64::from(operands.by).cast_unsigned() & 63)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshr64SU6,
        Xshr64SU6,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, true)?;
            sink.text(" >>> ")?;
            sink.sized_decimal(6, i64::from(operands.by).cast_unsigned() & 63)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xshr64UU6,
        Xshr64UU6,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" >> ")?;
            sink.sized_decimal(6, i64::from(operands.by).cast_unsigned() & 63)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xneg32,
        Xneg32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            sink.text("-")?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xneg64,
        Xneg64,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            sink.text("-")?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xeq64,
        Xeq64,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" == ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xneq64,
        Xneq64,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" != ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xslt64,
        Xslt64,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, true)?;
            sink.text(" < ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, true)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xslteq64,
        Xslteq64,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, true)?;
            sink.text(" <= ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, true)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xult64,
        Xult64,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" < ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xulteq64,
        Xulteq64,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" <= ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xeq32,
        Xeq32,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" == ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xneq32,
        Xneq32,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" != ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xslt32,
        Xslt32,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, true)?;
            sink.text(" < ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, true)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xslteq32,
        Xslteq32,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, true)?;
            sink.text(" <= ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, true)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xult32,
        Xult32,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" < ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xulteq32,
        Xulteq32,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" <= ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::load!(emit_XLoad8U32O32, XLoad8U32O32, 8, false, false);

    crate::rtl::load!(emit_XLoad8S32O32, XLoad8S32O32, 8, true, false);

    crate::rtl::load!(emit_XLoad16LeU32O32, XLoad16LeU32O32, 16, false, false);

    crate::rtl::load!(emit_XLoad16LeS32O32, XLoad16LeS32O32, 16, true, false);

    crate::rtl::load!(emit_XLoad32LeO32, XLoad32LeO32, 32, false, false);

    crate::rtl::load!(emit_XLoad64LeO32, XLoad64LeO32, 64, false, false);

    crate::rtl::store!(emit_XStore8O32, XStore8O32, 8, false, false);

    crate::rtl::store!(emit_XStore16LeO32, XStore16LeO32, 16, false, false);

    crate::rtl::store!(emit_XStore32LeO32, XStore32LeO32, 32, false, false);

    crate::rtl::store!(emit_XStore64LeO32, XStore64LeO32, 64, false, false);

    crate::rtl::load!(emit_XLoad8U32Z, XLoad8U32Z, 8, false, true);

    crate::rtl::load!(emit_XLoad8S32Z, XLoad8S32Z, 8, true, true);

    crate::rtl::load!(emit_XLoad16LeU32Z, XLoad16LeU32Z, 16, false, true);

    crate::rtl::load!(emit_XLoad16LeS32Z, XLoad16LeS32Z, 16, true, true);

    crate::rtl::load!(emit_XLoad32LeZ, XLoad32LeZ, 32, false, true);

    crate::rtl::load!(emit_XLoad64LeZ, XLoad64LeZ, 64, false, true);

    crate::rtl::store!(emit_XStore8Z, XStore8Z, 8, false, true);

    crate::rtl::store!(emit_XStore16LeZ, XStore16LeZ, 16, false, true);

    crate::rtl::store!(emit_XStore32LeZ, XStore32LeZ, 32, false, true);

    crate::rtl::store!(emit_XStore64LeZ, XStore64LeZ, 64, false, true);

    crate::rtl::assignment!(
        emit_Zext8,
        Zext8,
        [into, from],
        |operands, sink, options| {
            sink.text("{{(XLEN-8){")?;
            sink.text("1'b0")?;
            sink.text("}}, ")?;
            sink.register(operands.from.register)?;
            sink.text("[7:0]}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Zext16,
        Zext16,
        [into, from],
        |operands, sink, options| {
            sink.text("{{(XLEN-16){")?;
            sink.text("1'b0")?;
            sink.text("}}, ")?;
            sink.register(operands.from.register)?;
            sink.text("[15:0]}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Zext32,
        Zext32,
        [into, from],
        |operands, sink, options| {
            sink.text("{{(XLEN-32){")?;
            sink.text("1'b0")?;
            sink.text("}}, ")?;
            sink.register(operands.from.register)?;
            sink.text("[31:0]}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Sext8,
        Sext8,
        [into, from],
        |operands, sink, options| {
            sink.text("{{(XLEN-8){")?;
            sink.register(operands.from.register)?;
            sink.text("[7]")?;
            sink.text("}}, ")?;
            sink.register(operands.from.register)?;
            sink.text("[7:0]}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Sext16,
        Sext16,
        [into, from],
        |operands, sink, options| {
            sink.text("{{(XLEN-16){")?;
            sink.register(operands.from.register)?;
            sink.text("[15]")?;
            sink.text("}}, ")?;
            sink.register(operands.from.register)?;
            sink.text("[15:0]}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Sext32,
        Sext32,
        [into, from],
        |operands, sink, options| {
            sink.text("{{(XLEN-32){")?;
            sink.register(operands.from.register)?;
            sink.text("[31]")?;
            sink.text("}}, ")?;
            sink.register(operands.from.register)?;
            sink.text("[31:0]}")?;
        }
    );

    crate::rtl::assignment!(
        emit_XAbs32,
        XAbs32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.from.register, 32, 64, true)?;
            sink.text(" < 0) ? -")?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" : ")?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XAbs64,
        XAbs64,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.from.register, 64, 64, true)?;
            sink.text(" < 0) ? -")?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" : ")?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_XDiv32S,
        XDiv32S,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, true)?;
            sink.text(" / ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, true)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XDiv64S,
        XDiv64S,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, true)?;
            sink.text(" / ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, true)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_XDiv32U,
        XDiv32U,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" / ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XDiv64U,
        XDiv64U,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" / ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_XRem32S,
        XRem32S,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, true)?;
            sink.text(" % ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, true)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XRem64S,
        XRem64S,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, true)?;
            sink.text(" % ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, true)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_XRem32U,
        XRem32U,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" % ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XRem64U,
        XRem64U,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" % ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_XBand32,
        XBand32,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" & ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xband32S8,
        Xband32S8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" & ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xband32S32,
        Xband32S32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" & ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate.cast_signed()),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XBand64,
        XBand64,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" & ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xband64S8,
        Xband64S8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" & ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xband64S32,
        Xband64S32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" & ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate.cast_signed()),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_XBor32,
        XBor32,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" | ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xbor32S8,
        Xbor32S8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" | ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xbor32S32,
        Xbor32S32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" | ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate.cast_signed()),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XBor64,
        XBor64,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" | ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xbor64S8,
        Xbor64S8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" | ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xbor64S32,
        Xbor64S32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" | ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate.cast_signed()),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_XBxor32,
        XBxor32,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" ^ ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xbxor32S8,
        Xbxor32S8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" ^ ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xbxor32S32,
        Xbxor32S32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" ^ ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate.cast_signed()),
                32,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XBxor64,
        XBxor64,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" ^ ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xbxor64S8,
        Xbxor64S8,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" ^ ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xbxor64S32,
        Xbxor64S32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" ^ ")?;
            crate::rtl::constant(
                sink,
                i64::from(operands.immediate.cast_signed()),
                options.register_bits,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_XBnot32,
        XBnot32,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            sink.text("~")?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XBnot64,
        XBnot64,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            sink.text("~")?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmin32U,
        Xmin32U,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" < ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            sink.text(") ? ")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" : ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmin32S,
        Xmin32S,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, true)?;
            sink.text(" < ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, true)?;
            sink.text(") ? ")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" : ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmax32U,
        Xmax32U,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" > ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            sink.text(") ? ")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" : ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmax32S,
        Xmax32S,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, true)?;
            sink.text(" > ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, true)?;
            sink.text(") ? ")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" : ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmin64U,
        Xmin64U,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" < ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            sink.text(") ? ")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" : ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmin64S,
        Xmin64S,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, true)?;
            sink.text(" < ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, true)?;
            sink.text(") ? ")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" : ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmax64U,
        Xmax64U,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" > ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            sink.text(") ? ")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" : ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xmax64S,
        Xmax64S,
        [into, lhs, rhs],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, true)?;
            sink.text(" > ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, true)?;
            sink.text(") ? ")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" : ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_XSelect32,
        XSelect32,
        [into, condition, if_true, if_false],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            sink.text("(")?;
            crate::rtl::register(
                sink,
                operands.condition.register,
                32,
                64,
                false,
            )?;
            sink.text(" != 0) ? ")?;
            crate::rtl::register(
                sink,
                operands.if_true.register,
                32,
                64,
                false,
            )?;
            sink.text(" : ")?;
            crate::rtl::register(
                sink,
                operands.if_false.register,
                32,
                64,
                false,
            )?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_XSelect64,
        XSelect64,
        [into, condition, if_true, if_false],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            sink.text("(")?;
            crate::rtl::register(
                sink,
                operands.condition.register,
                64,
                64,
                false,
            )?;
            sink.text(" != 0) ? ")?;
            crate::rtl::register(
                sink,
                operands.if_true.register,
                64,
                64,
                false,
            )?;
            sink.text(" : ")?;
            crate::rtl::register(
                sink,
                operands.if_false.register,
                64,
                64,
                false,
            )?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::atomic_load!(emit_AtomicLoadI8, AtomicLoadI8, 8, false);

    crate::rtl::atomic_load!(
        emit_AtomicLoadI16Little,
        AtomicLoadI16Little,
        16,
        false
    );

    crate::rtl::atomic_load!(emit_AtomicLoadI16Big, AtomicLoadI16Big, 16, true);

    crate::rtl::atomic_load!(
        emit_AtomicLoadI32Little,
        AtomicLoadI32Little,
        32,
        false
    );

    crate::rtl::atomic_load!(emit_AtomicLoadI32Big, AtomicLoadI32Big, 32, true);

    crate::rtl::atomic_load!(
        emit_AtomicLoadI64Little,
        AtomicLoadI64Little,
        64,
        false
    );

    crate::rtl::atomic_load!(emit_AtomicLoadI64Big, AtomicLoadI64Big, 64, true);

    crate::rtl::atomic_store!(emit_AtomicStoreI8, AtomicStoreI8, 8, false);

    crate::rtl::atomic_store!(
        emit_AtomicStoreI16Little,
        AtomicStoreI16Little,
        16,
        false
    );

    crate::rtl::atomic_store!(
        emit_AtomicStoreI16Big,
        AtomicStoreI16Big,
        16,
        true
    );

    crate::rtl::atomic_store!(
        emit_AtomicStoreI32Little,
        AtomicStoreI32Little,
        32,
        false
    );

    crate::rtl::atomic_store!(
        emit_AtomicStoreI32Big,
        AtomicStoreI32Big,
        32,
        true
    );

    crate::rtl::atomic_store!(
        emit_AtomicStoreI64Little,
        AtomicStoreI64Little,
        64,
        false
    );

    crate::rtl::atomic_store!(
        emit_AtomicStoreI64Big,
        AtomicStoreI64Big,
        64,
        true
    );

    crate::rtl::atomic!(
        emit_AtomicCompareAndSwapI8,
        AtomicCompareAndSwapI8,
        8,
        false,
        CompareAndSwap
    );

    crate::rtl::atomic!(
        emit_AtomicCompareAndSwapI16Little,
        AtomicCompareAndSwapI16Little,
        16,
        false,
        CompareAndSwap
    );

    crate::rtl::atomic!(
        emit_AtomicCompareAndSwapI16Big,
        AtomicCompareAndSwapI16Big,
        16,
        true,
        CompareAndSwap
    );

    crate::rtl::atomic!(
        emit_AtomicCompareAndSwapI32Little,
        AtomicCompareAndSwapI32Little,
        32,
        false,
        CompareAndSwap
    );

    crate::rtl::atomic!(
        emit_AtomicCompareAndSwapI32Big,
        AtomicCompareAndSwapI32Big,
        32,
        true,
        CompareAndSwap
    );

    crate::rtl::atomic!(
        emit_AtomicCompareAndSwapI64Little,
        AtomicCompareAndSwapI64Little,
        64,
        false,
        CompareAndSwap
    );

    crate::rtl::atomic!(
        emit_AtomicCompareAndSwapI64Big,
        AtomicCompareAndSwapI64Big,
        64,
        true,
        CompareAndSwap
    );

    crate::rtl::atomic!(emit_AtomicAddI8, AtomicAddI8, 8, false, Add);

    crate::rtl::atomic!(
        emit_AtomicAddI16Little,
        AtomicAddI16Little,
        16,
        false,
        Add
    );

    crate::rtl::atomic!(emit_AtomicAddI16Big, AtomicAddI16Big, 16, true, Add);

    crate::rtl::atomic!(
        emit_AtomicAddI32Little,
        AtomicAddI32Little,
        32,
        false,
        Add
    );

    crate::rtl::atomic!(emit_AtomicAddI32Big, AtomicAddI32Big, 32, true, Add);

    crate::rtl::atomic!(
        emit_AtomicAddI64Little,
        AtomicAddI64Little,
        64,
        false,
        Add
    );

    crate::rtl::atomic!(emit_AtomicAddI64Big, AtomicAddI64Big, 64, true, Add);

    crate::rtl::atomic!(emit_AtomicSubI8, AtomicSubI8, 8, false, Sub);

    crate::rtl::atomic!(
        emit_AtomicSubI16Little,
        AtomicSubI16Little,
        16,
        false,
        Sub
    );

    crate::rtl::atomic!(emit_AtomicSubI16Big, AtomicSubI16Big, 16, true, Sub);

    crate::rtl::atomic!(
        emit_AtomicSubI32Little,
        AtomicSubI32Little,
        32,
        false,
        Sub
    );

    crate::rtl::atomic!(emit_AtomicSubI32Big, AtomicSubI32Big, 32, true, Sub);

    crate::rtl::atomic!(
        emit_AtomicSubI64Little,
        AtomicSubI64Little,
        64,
        false,
        Sub
    );

    crate::rtl::atomic!(emit_AtomicSubI64Big, AtomicSubI64Big, 64, true, Sub);

    crate::rtl::atomic!(emit_AtomicAndI8, AtomicAndI8, 8, false, And);

    crate::rtl::atomic!(
        emit_AtomicAndI16Little,
        AtomicAndI16Little,
        16,
        false,
        And
    );

    crate::rtl::atomic!(emit_AtomicAndI16Big, AtomicAndI16Big, 16, true, And);

    crate::rtl::atomic!(
        emit_AtomicAndI32Little,
        AtomicAndI32Little,
        32,
        false,
        And
    );

    crate::rtl::atomic!(emit_AtomicAndI32Big, AtomicAndI32Big, 32, true, And);

    crate::rtl::atomic!(
        emit_AtomicAndI64Little,
        AtomicAndI64Little,
        64,
        false,
        And
    );

    crate::rtl::atomic!(emit_AtomicAndI64Big, AtomicAndI64Big, 64, true, And);

    crate::rtl::atomic!(emit_AtomicNandI8, AtomicNandI8, 8, false, Nand);

    crate::rtl::atomic!(
        emit_AtomicNandI16Little,
        AtomicNandI16Little,
        16,
        false,
        Nand
    );

    crate::rtl::atomic!(
        emit_AtomicNandI16Big,
        AtomicNandI16Big,
        16,
        true,
        Nand
    );

    crate::rtl::atomic!(
        emit_AtomicNandI32Little,
        AtomicNandI32Little,
        32,
        false,
        Nand
    );

    crate::rtl::atomic!(
        emit_AtomicNandI32Big,
        AtomicNandI32Big,
        32,
        true,
        Nand
    );

    crate::rtl::atomic!(
        emit_AtomicNandI64Little,
        AtomicNandI64Little,
        64,
        false,
        Nand
    );

    crate::rtl::atomic!(
        emit_AtomicNandI64Big,
        AtomicNandI64Big,
        64,
        true,
        Nand
    );

    crate::rtl::atomic!(emit_AtomicOrI8, AtomicOrI8, 8, false, Or);

    crate::rtl::atomic!(
        emit_AtomicOrI16Little,
        AtomicOrI16Little,
        16,
        false,
        Or
    );

    crate::rtl::atomic!(emit_AtomicOrI16Big, AtomicOrI16Big, 16, true, Or);

    crate::rtl::atomic!(
        emit_AtomicOrI32Little,
        AtomicOrI32Little,
        32,
        false,
        Or
    );

    crate::rtl::atomic!(emit_AtomicOrI32Big, AtomicOrI32Big, 32, true, Or);

    crate::rtl::atomic!(
        emit_AtomicOrI64Little,
        AtomicOrI64Little,
        64,
        false,
        Or
    );

    crate::rtl::atomic!(emit_AtomicOrI64Big, AtomicOrI64Big, 64, true, Or);

    crate::rtl::atomic!(emit_AtomicXorI8, AtomicXorI8, 8, false, Xor);

    crate::rtl::atomic!(
        emit_AtomicXorI16Little,
        AtomicXorI16Little,
        16,
        false,
        Xor
    );

    crate::rtl::atomic!(emit_AtomicXorI16Big, AtomicXorI16Big, 16, true, Xor);

    crate::rtl::atomic!(
        emit_AtomicXorI32Little,
        AtomicXorI32Little,
        32,
        false,
        Xor
    );

    crate::rtl::atomic!(emit_AtomicXorI32Big, AtomicXorI32Big, 32, true, Xor);

    crate::rtl::atomic!(
        emit_AtomicXorI64Little,
        AtomicXorI64Little,
        64,
        false,
        Xor
    );

    crate::rtl::atomic!(emit_AtomicXorI64Big, AtomicXorI64Big, 64, true, Xor);

    crate::rtl::atomic!(
        emit_AtomicExchangeI8,
        AtomicExchangeI8,
        8,
        false,
        Exchange
    );

    crate::rtl::atomic!(
        emit_AtomicExchangeI16Little,
        AtomicExchangeI16Little,
        16,
        false,
        Exchange
    );

    crate::rtl::atomic!(
        emit_AtomicExchangeI16Big,
        AtomicExchangeI16Big,
        16,
        true,
        Exchange
    );

    crate::rtl::atomic!(
        emit_AtomicExchangeI32Little,
        AtomicExchangeI32Little,
        32,
        false,
        Exchange
    );

    crate::rtl::atomic!(
        emit_AtomicExchangeI32Big,
        AtomicExchangeI32Big,
        32,
        true,
        Exchange
    );

    crate::rtl::atomic!(
        emit_AtomicExchangeI64Little,
        AtomicExchangeI64Little,
        64,
        false,
        Exchange
    );

    crate::rtl::atomic!(
        emit_AtomicExchangeI64Big,
        AtomicExchangeI64Big,
        64,
        true,
        Exchange
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMinI8,
        AtomicSignedMinI8,
        8,
        false,
        SignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMinI16Little,
        AtomicSignedMinI16Little,
        16,
        false,
        SignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMinI16Big,
        AtomicSignedMinI16Big,
        16,
        true,
        SignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMinI32Little,
        AtomicSignedMinI32Little,
        32,
        false,
        SignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMinI32Big,
        AtomicSignedMinI32Big,
        32,
        true,
        SignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMinI64Little,
        AtomicSignedMinI64Little,
        64,
        false,
        SignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMinI64Big,
        AtomicSignedMinI64Big,
        64,
        true,
        SignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMaxI8,
        AtomicSignedMaxI8,
        8,
        false,
        SignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMaxI16Little,
        AtomicSignedMaxI16Little,
        16,
        false,
        SignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMaxI16Big,
        AtomicSignedMaxI16Big,
        16,
        true,
        SignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMaxI32Little,
        AtomicSignedMaxI32Little,
        32,
        false,
        SignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMaxI32Big,
        AtomicSignedMaxI32Big,
        32,
        true,
        SignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMaxI64Little,
        AtomicSignedMaxI64Little,
        64,
        false,
        SignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicSignedMaxI64Big,
        AtomicSignedMaxI64Big,
        64,
        true,
        SignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMinI8,
        AtomicUnsignedMinI8,
        8,
        false,
        UnsignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMinI16Little,
        AtomicUnsignedMinI16Little,
        16,
        false,
        UnsignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMinI16Big,
        AtomicUnsignedMinI16Big,
        16,
        true,
        UnsignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMinI32Little,
        AtomicUnsignedMinI32Little,
        32,
        false,
        UnsignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMinI32Big,
        AtomicUnsignedMinI32Big,
        32,
        true,
        UnsignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMinI64Little,
        AtomicUnsignedMinI64Little,
        64,
        false,
        UnsignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMinI64Big,
        AtomicUnsignedMinI64Big,
        64,
        true,
        UnsignedMin
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMaxI8,
        AtomicUnsignedMaxI8,
        8,
        false,
        UnsignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMaxI16Little,
        AtomicUnsignedMaxI16Little,
        16,
        false,
        UnsignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMaxI16Big,
        AtomicUnsignedMaxI16Big,
        16,
        true,
        UnsignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMaxI32Little,
        AtomicUnsignedMaxI32Little,
        32,
        false,
        UnsignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMaxI32Big,
        AtomicUnsignedMaxI32Big,
        32,
        true,
        UnsignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMaxI64Little,
        AtomicUnsignedMaxI64Little,
        64,
        false,
        UnsignedMax
    );

    crate::rtl::atomic!(
        emit_AtomicUnsignedMaxI64Big,
        AtomicUnsignedMaxI64Big,
        64,
        true,
        UnsignedMax
    );

    crate::rtl::load!(emit_XLoad32LeS64O32, XLoad32LeS64O32, 32, true, false);

    crate::rtl::load!(emit_XLoad32LeS64Z, XLoad32LeS64Z, 32, true, true);

    crate::rtl::assignment!(
        emit_Xsgt32,
        Xsgt32,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, true)?;
            sink.text(" > ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, true)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xsgteq32,
        Xsgteq32,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, true)?;
            sink.text(" >= ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, true)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xugt32,
        Xugt32,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" > ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xugteq32,
        Xugteq32,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" >= ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xsgt64,
        Xsgt64,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, true)?;
            sink.text(" > ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, true)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xsgteq64,
        Xsgteq64,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, true)?;
            sink.text(" >= ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, true)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xugt64,
        Xugt64,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" > ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::assignment!(
        emit_Xugteq64,
        Xugteq64,
        [into, lhs, rhs],
        |operands, sink, options| {
            sink.text("(")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" >= ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            sink.text(") ? {{(XLEN-1){1'b0}}, 1'b1} : {XLEN{1'b0}}")?;
        }
    );

    crate::rtl::branch!(
        emit_BrIfXsgt32,
        BrIfXsgt32,
        lhs,
        register(rhs),
        32,
        true,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXsgteq32,
        BrIfXsgteq32,
        lhs,
        register(rhs),
        32,
        true,
        " >= "
    );

    crate::rtl::branch!(
        emit_BrIfXugt32,
        BrIfXugt32,
        lhs,
        register(rhs),
        32,
        false,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXugteq32,
        BrIfXugteq32,
        lhs,
        register(rhs),
        32,
        false,
        " >= "
    );

    crate::rtl::branch!(
        emit_BrIfXsgt64,
        BrIfXsgt64,
        lhs,
        register(rhs),
        64,
        true,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXsgteq64,
        BrIfXsgteq64,
        lhs,
        register(rhs),
        64,
        true,
        " >= "
    );

    crate::rtl::branch!(
        emit_BrIfXugt64,
        BrIfXugt64,
        lhs,
        register(rhs),
        64,
        false,
        " > "
    );

    crate::rtl::branch!(
        emit_BrIfXugteq64,
        BrIfXugteq64,
        lhs,
        register(rhs),
        64,
        false,
        " >= "
    );

    crate::rtl::assignment!(
        emit_Xlowbits32U6,
        Xlowbits32U6,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.from.register, 32, 64, false)?;
            sink.text(" & ({32{1'b1}} >> (32 - ")?;
            sink.sized_decimal(5, i64::from(operands.by).cast_unsigned() & 31)?;
            sink.text("))")?;
            crate::rtl::fill_end(sink, 32)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xlowbits64U6,
        Xlowbits64U6,
        [into, from],
        |operands, sink, options| {
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.from.register, 64, 64, false)?;
            sink.text(" & ({64{1'b1}} >> (64 - ")?;
            sink.sized_decimal(6, i64::from(operands.by).cast_unsigned() & 63)?;
            sink.text("))")?;
            crate::rtl::fill_end(sink, 64)?;
        }
    );

    crate::rtl::assignment!(
        emit_Xpcadd,
        Xpcadd,
        [into],
        |operands, sink, options| {
            crate::rtl::constant(
                sink,
                i64::from(operands.address),
                options.register_bits,
                false,
            )?;
        }
    );

    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { into, opcode } = selecting;
        select::banked(opcode.opcode())?;
        select::reached(opcode.opcode())?;
        if let ::polyasm_format::operands::OpCode::BrTable32(table) = opcode {
            if table.arms.is_empty() || table.arms.iter().any(Option::is_none) {
                bail!(
                    InvalidData,
                    "a selected table must have complete arms and a default"
                )
            }
            let Some(slots) = into.get_mut(..table.arms.len()) else {
                bail!(OutOfMemory, "selection has no room for every table arm")
            };
            for (slot, landing) in slots.iter_mut().zip(table.arms) {
                *slot = Selected {
                    instruction: None,
                    table: Some(select::TableArm {
                        index: table.index,
                        count: table.arms.len(),
                        landing: landing.ok_or_else(|| {
                            error!(InvalidData, "absent table arm")
                        })?,
                    }),
                };
            }
            return Ok(slots.len());
        }
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the arm this instruction becomes"
            )
        };
        *slot = select::retained(opcode)?;
        Ok(1)
    }

    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        // A local arm writer borrows only the caller's output. It leaves
        // instruction evaluation, this machine's image and its state alone.
        let mut writer = VerilogMachine::<REGISTERS> {
            identity: self.identity,
            address_bits: self.address_bits,
            module_prefix: self.module_prefix.clone(),
            register_bits: self.register_bits,
            reset_active_high: self.reset_active_high,
            stack_bytes: self.stack_bytes,
            target: self.target.clone(),
            assembled: false,
            board: self.board,
            bodies: Rc::clone(&self.bodies),
            code: Rc::clone(&self.code),
            cycles: 0,
            emitted: 0,
            emitted_records: Vec::new(),
            frame_ceiling: self.frame_ceiling,
            linear: &mut [],
            object: into,
            opened: Some(0),
            opened_at: 0,
            opened_arms: 0,
            private_depth: 0,
            private_slots: BTreeMap::new(),
            emitted_slots: BTreeSet::new(),
            position: 0,
            records: 0,
            registers: [0; REGISTERS],
            retired: 0,
            stack: self.stack,
        };
        let mut remaining = emits;
        while let Some((selected, rest)) = remaining.split_first() {
            if let Some(table) = selected.table {
                let group = remaining.get(..table.count).ok_or_else(|| {
                    error!(InvalidData, "a selected table is incomplete")
                })?;
                let mut arms = Vec::with_capacity(table.count);
                for selected in group {
                    let arm = selected.table.ok_or_else(|| {
                        error!(
                            InvalidData,
                            "a selected table contains another instruction"
                        )
                    })?;
                    if arm.index != table.index || arm.count != table.count {
                        bail!(InvalidData, "selected table arms disagree")
                    }
                    arms.push(Some(arm.landing));
                }
                writer.emit_BrTable32(&carried::BrTable32 {
                    index: table.index,
                    arms: &arms,
                })?;
                remaining = &remaining[table.count..];
            } else {
                let instruction =
                    selected.instruction.as_ref().ok_or_else(|| {
                        error!(
                            InvalidData,
                            "an empty selection holds no instruction"
                        )
                    })?;
                writer.emit(instruction)?;
                remaining = rest;
            }
        }
        Ok(writer.emitted)
    }

    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.assembled
            || self
                .emitted_records
                .iter()
                .any(|emitted| emitted.record == record)
        {
            bail!(
                InvalidInput,
                "the record is already part of the emitted circuit"
            )
        }
        if self.opened.is_some() {
            bail!(InvalidInput, "a record stands open for emission")
        }
        Self::body(&self.code, &self.bodies, record)?;
        let stack_top = linear_length(self.linear)?;
        let Self {
            emitted,
            object,
            address_bits,
            module_prefix,
            register_bits,
            reset_active_high,
            stack_bytes,
            target,
            ..
        } = self;
        let options = &VerilogMachineOptions {
            address_bits: *address_bits,
            module_prefix,
            register_bits: *register_bits,
            reset_active_high: *reset_active_high,
            stack_bytes: *stack_bytes,
            target,
        };
        let Some(room) = object.get_mut(*emitted..) else {
            bail!(StorageFull, "the object buffer is too small")
        };
        let mut sink = Sink::new(room);
        emit::module_open(
            &mut sink,
            emit::ModuleOpening {
                options,
                record: Some(record),
                registers: register_width::<REGISTERS>(),
                stack_top,
                call_depth: CALL_DEPTH,
            },
        )?;
        let written = sink.written();
        *emitted += written;
        self.opened = Some(record);
        self.opened_at = self.emitted - written;
        self.opened_arms = self.emitted;
        self.position = 0;
        Ok(())
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        let record = self.opened.take().ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        self.emitted_records.push(EmittedRecord {
            record,
            arms: self.opened_arms..self.emitted,
        });
        let Self {
            emitted, object, ..
        } = self;
        let Some(room) = object.get_mut(*emitted..) else {
            bail!(StorageFull, "the object buffer is too small")
        };
        let mut sink = Sink::new(room);
        emit::module_close(&mut sink, &self.emitted_slots)?;
        *emitted += sink.written();
        self.records += 1;
        Ok(self.emitted - self.opened_at)
    }

    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        let Labeled { step } = labeled;
        if self.opened.is_none() {
            bail!(InvalidInput, "a landing arrived with no record open")
        }
        if step != self.position {
            bail!(
                InvalidInput,
                "a landing names step {step} while standing before arm {}",
                self.position
            )
        }
        Ok(())
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design leaves record {} unplaced on {:?}",
            called.record,
            called.machine
        )
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        let Trapped { reason, .. } = trapped;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("trapped <= 1'b1;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("trap_kind <= ")?;
            sink.sized_decimal(8, u64::from(reason.code()))?;
            sink.text(";")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("status <= {XLEN{1'b1}};")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("done <= 1'b1;")?;
            sink.newline()?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                position + 1,
            )?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_Ret(&mut self, operands: &carried::Ret<'_>) -> Result<()> {
        let _ = operands;
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text("                if (call_depth == 0) begin\n                    status <= x[0];\n                    done <= 1'b1;\n                end else begin\n                    for (index = 0; index < PRIVATE_SLOTS; index = index + 1) private_valid[call_depth*PRIVATE_SLOTS + index] <= 1'b0;\n                    call_depth <= call_depth - 1;\n                    current_record <= return_record[call_depth - 1];\n                    pc <= return_pc[call_depth - 1];\n                    sp <= return_sp[call_depth - 1];\n                    frame_ceiling <= return_ceiling[call_depth - 1];\n                end\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_Call(&mut self, operands: &carried::Call<'_>) -> Result<()> {
        let _ = operands;
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position) + 1)?;
        sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        for (index = 0; index < PRIVATE_SLOTS; index = index + 1) private_valid[(call_depth + 1)*PRIVATE_SLOTS + index] <= 1'b0;\n                        current_record <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(operands.record))?;
        sink.text(";\n                        pc <= {ALEN{1'b0}};\n")?;
        sink.text("                    end\n                end else begin\n                    phase <= phase + 32'd1;\n                end\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_Call1(&mut self, operands: &carried::Call1<'_>) -> Result<()> {
        let _ = operands;
        self.registers
            .get(usize::from(operands.argument0.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the call argument is outside the register file"
                )
            })?;
        self.registers.first().ok_or_else(|| {
            error!(
                InvalidInput,
                "the register file has no room for the call arguments"
            )
        })?;
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position) + 1)?;
        sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        for (index = 0; index < PRIVATE_SLOTS; index = index + 1) private_valid[(call_depth + 1)*PRIVATE_SLOTS + index] <= 1'b0;\n                        current_record <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(operands.record))?;
        sink.text(";\n                        pc <= {ALEN{1'b0}};\n")?;
        sink.text("                        x[0] <= x[")?;
        sink.decimal(u64::from(operands.argument0.register.number()))?;
        sink.text("];\n")?;
        sink.text("                    end\n                end else begin\n                    phase <= phase + 32'd1;\n                end\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_Call2(&mut self, operands: &carried::Call2<'_>) -> Result<()> {
        let _ = operands;
        self.registers
            .get(usize::from(operands.argument0.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the call argument is outside the register file"
                )
            })?;
        self.registers
            .get(usize::from(operands.argument1.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the call argument is outside the register file"
                )
            })?;
        self.registers.get(1).ok_or_else(|| {
            error!(
                InvalidInput,
                "the register file has no room for the call arguments"
            )
        })?;
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position) + 1)?;
        sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        for (index = 0; index < PRIVATE_SLOTS; index = index + 1) private_valid[(call_depth + 1)*PRIVATE_SLOTS + index] <= 1'b0;\n                        current_record <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(operands.record))?;
        sink.text(";\n                        pc <= {ALEN{1'b0}};\n")?;
        sink.text("                        x[0] <= x[")?;
        sink.decimal(u64::from(operands.argument0.register.number()))?;
        sink.text("];\n")?;
        sink.text("                        x[1] <= x[")?;
        sink.decimal(u64::from(operands.argument1.register.number()))?;
        sink.text("];\n")?;
        sink.text("                    end\n                end else begin\n                    phase <= phase + 32'd1;\n                end\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_Call3(&mut self, operands: &carried::Call3<'_>) -> Result<()> {
        let _ = operands;
        self.registers
            .get(usize::from(operands.argument0.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the call argument is outside the register file"
                )
            })?;
        self.registers
            .get(usize::from(operands.argument1.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the call argument is outside the register file"
                )
            })?;
        self.registers
            .get(usize::from(operands.argument2.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the call argument is outside the register file"
                )
            })?;
        self.registers.get(2).ok_or_else(|| {
            error!(
                InvalidInput,
                "the register file has no room for the call arguments"
            )
        })?;
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position) + 1)?;
        sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        for (index = 0; index < PRIVATE_SLOTS; index = index + 1) private_valid[(call_depth + 1)*PRIVATE_SLOTS + index] <= 1'b0;\n                        current_record <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(operands.record))?;
        sink.text(";\n                        pc <= {ALEN{1'b0}};\n")?;
        sink.text("                        x[0] <= x[")?;
        sink.decimal(u64::from(operands.argument0.register.number()))?;
        sink.text("];\n")?;
        sink.text("                        x[1] <= x[")?;
        sink.decimal(u64::from(operands.argument1.register.number()))?;
        sink.text("];\n")?;
        sink.text("                        x[2] <= x[")?;
        sink.decimal(u64::from(operands.argument2.register.number()))?;
        sink.text("];\n")?;
        sink.text("                    end\n                end else begin\n                    phase <= phase + 32'd1;\n                end\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_Call4(&mut self, operands: &carried::Call4<'_>) -> Result<()> {
        let _ = operands;
        self.registers
            .get(usize::from(operands.argument0.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the call argument is outside the register file"
                )
            })?;
        self.registers
            .get(usize::from(operands.argument1.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the call argument is outside the register file"
                )
            })?;
        self.registers
            .get(usize::from(operands.argument2.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the call argument is outside the register file"
                )
            })?;
        self.registers
            .get(usize::from(operands.argument3.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the call argument is outside the register file"
                )
            })?;
        self.registers.get(3).ok_or_else(|| {
            error!(
                InvalidInput,
                "the register file has no room for the call arguments"
            )
        })?;
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position) + 1)?;
        sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        for (index = 0; index < PRIVATE_SLOTS; index = index + 1) private_valid[(call_depth + 1)*PRIVATE_SLOTS + index] <= 1'b0;\n                        current_record <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(operands.record))?;
        sink.text(";\n                        pc <= {ALEN{1'b0}};\n")?;
        sink.text("                        x[0] <= x[")?;
        sink.decimal(u64::from(operands.argument0.register.number()))?;
        sink.text("];\n")?;
        sink.text("                        x[1] <= x[")?;
        sink.decimal(u64::from(operands.argument1.register.number()))?;
        sink.text("];\n")?;
        sink.text("                        x[2] <= x[")?;
        sink.decimal(u64::from(operands.argument2.register.number()))?;
        sink.text("];\n")?;
        sink.text("                        x[3] <= x[")?;
        sink.decimal(u64::from(operands.argument3.register.number()))?;
        sink.text("];\n")?;
        sink.text("                    end\n                end else begin\n                    phase <= phase + 32'd1;\n                end\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no CallIndirect call stack"
        )
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                operands.target,
            )?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let Some((default, arms)) = operands.arms.split_last() else {
            bail!(InvalidData, "a jump table has no default arm")
        };
        if operands.arms.iter().any(Option::is_none) {
            bail!(InvalidData, "a jump table has an absent arm")
        }
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.text("case (")?;
            crate::rtl::register(
                sink,
                operands.index.register,
                32,
                options.register_bits,
                false,
            )?;
            sink.text(")\n")?;
            for (index, target) in arms.iter().enumerate() {
                sink.sized_decimal(
                    32,
                    u64::try_from(index).map_err(|_| {
                        error!(InvalidData, "too many table arms")
                    })?,
                )?;
                sink.text(": ")?;
                crate::rtl::transfer(
                    sink,
                    options,
                    0,
                    target.ok_or_else(|| {
                        error!(InvalidData, "absent table arm")
                    })?,
                )?;
            }
            sink.text("default: ")?;
            crate::rtl::transfer(
                sink,
                options,
                0,
                default
                    .ok_or_else(|| error!(InvalidData, "absent default arm"))?,
            )?;
            sink.text("endcase\n")?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad8U32G32 unit")
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad8S32G32 unit")
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeU32G32 unit"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeS32G32 unit"
        )
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad32LeG32 unit")
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad64LeG32 unit")
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore8G32 unit")
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore16LeG32 unit")
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore32LeG32 unit")
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore64LeG32 unit")
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad8U32G32Bne unit"
        )
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad8S32G32Bne unit"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeU32G32Bne unit"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeS32G32Bne unit"
        )
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad32LeG32Bne unit"
        )
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad64LeG32Bne unit"
        )
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore8G32Bne unit")
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XStore16LeG32Bne unit"
        )
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XStore32LeG32Bne unit"
        )
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XStore64LeG32Bne unit"
        )
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("if ((sp < ")?;
            sink.sized_decimal(options.address_bits, u64::from(0u32))?;

            sink.text(") || (sp - ")?;
            sink.sized_decimal(options.address_bits, u64::from(0u32))?;
            sink.text(" < STACK_FLOOR)) begin\n")?;
            sink.text(
        "trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1;\nend else begin\n",
    )?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("sp <= sp")?;
            sink.text(" - ")?;
            sink.sized_decimal(options.address_bits, u64::from(0u32))?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                position + 1,
            )?;
            sink.text("end\n")?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("if ((frame_ceiling < sp) || (frame_ceiling - sp < ")?;
            sink.sized_decimal(options.address_bits, u64::from(0u32))?;

            sink.text(")) begin\n")?;
            sink.text(
        "trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1;\nend else begin\n",
    )?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("sp <= sp")?;
            sink.text(" + ")?;
            sink.sized_decimal(options.address_bits, u64::from(0u32))?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                position + 1,
            )?;
            sink.text("end\n")?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        let frame = crate::frame::Frame::new(
            operands.extent.map(NonZeroU32::get).unwrap_or(0),
            operands.preserved,
            REGISTERS,
            self.register_bits,
        )?;
        self.arm(|sink, options, position| {
            frame.emit(
                sink,
                options,
                position,
                crate::frame::Direction::Reserve,
            )
        })
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        let frame = crate::frame::Frame::new(
            operands.extent.map(NonZeroU32::get).unwrap_or(0),
            operands.preserved,
            REGISTERS,
            self.register_bits,
        )?;
        self.arm(|sink, options, position| {
            frame.emit(
                sink,
                options,
                position,
                crate::frame::Direction::Release,
            )
        })
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("if ((sp < ")?;
            sink.sized_decimal(options.address_bits, u64::from(operands.word))?;

            sink.text(") || (sp - ")?;
            sink.sized_decimal(options.address_bits, u64::from(operands.word))?;
            sink.text(" < STACK_FLOOR)) begin\n")?;
            sink.text(
        "trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1;\nend else begin\n",
    )?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("sp <= sp")?;
            sink.text(" - ")?;
            sink.sized_decimal(options.address_bits, u64::from(operands.word))?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                position + 1,
            )?;
            sink.text("end\n")?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("if ((frame_ceiling < sp) || (frame_ceiling - sp < ")?;
            sink.sized_decimal(options.address_bits, u64::from(operands.word))?;

            sink.text(")) begin\n")?;
            sink.text(
        "trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1;\nend else begin\n",
    )?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("sp <= sp")?;
            sink.text(" + ")?;
            sink.sized_decimal(options.address_bits, u64::from(operands.word))?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                position + 1,
            )?;
            sink.text("end\n")?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("trapped <= 1'b1;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("trap_kind <= ")?;
            sink.sized_decimal(
                8,
                u64::from(::polyasm_format::fault::Reason::Trap.code()),
            )?;
            sink.text(";")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("status <= {XLEN{1'b1}};")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("done <= 1'b1;")?;
            sink.newline()?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        let descriptor = syscall::by_id(operands.syscall).ok_or_else(|| {
            error!(Unsupported, "no host call {}", operands.syscall)
        })?;
        let ordinal = u32::from(descriptor.id().to_byte());
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("host_request <= 1'b1;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("host_ordinal <= ")?;
            sink.sized_decimal(8, u64::from(ordinal))?;
            sink.text(";")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("if (host_ready) begin")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("atomic_result <= host_answer;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("host_answered <= 1'b1;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("end")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text(
                "if ((host_ready || host_answered) && \
         phase + 32'd1 >= CALL_CYCLES) begin",
            )?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.register(Register::R0)?;
            sink.text(" <= host_ready ? host_answer : atomic_result;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("host_request <= 1'b0;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("host_answered <= 1'b0;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("phase <= 32'd0;")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 2,
                position + 1,
            )?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("end else begin")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("phase <= phase + 32'd1;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("end")?;
            sink.newline()?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.register(operands.into.register)?;
            sink.text(" <= sp;")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                position + 1,
            )?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XmovLr unit")
    }

    #[inline]
    fn emit_Bswap16(&mut self, operands: &carried::Bswap16<'_>) -> Result<()> {
        (self.register_bits >= 16).then_some(()).ok_or_else(|| {
            error!(InvalidInput, "Bswap16 requires its complete register width")
        })?;
        self.registers
            .get(usize::from(operands.into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.from.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text("                ")?;
        sink.register(operands.into.register)?;
        sink.text(" <= {48'd0, ")?;
        sink.register(operands.from.register)?;
        sink.text("[7:0], ")?;
        sink.register(operands.from.register)?;
        sink.text("[15:8]};\n                pc <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position) + 1)?;
        sink.text(";\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &carried::XSpill64<'_>,
    ) -> Result<()> {
        (self.register_bits == 64).then_some(()).ok_or_else(|| {
            error!(
                InvalidInput,
                "XSpill64 requires its complete register width"
            )
        })?;
        self.registers
            .get(usize::from(operands.value.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.emitted_slots.insert(operands.slot);
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text("                private_values[call_depth * PRIVATE_SLOTS + PRIVATE_SLOT_")?;
        sink.decimal(u64::from(operands.slot.index))?;
        sink.text("] <= ")?;
        sink.register(operands.value.register)?;
        sink.text(
            ";\n                private_valid[call_depth*PRIVATE_SLOTS + PRIVATE_SLOT_",
        )?;
        sink.decimal(u64::from(operands.slot.index))?;
        sink.text("] <= 1'b1;\n                pc <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position) + 1)?;
        sink.text(";\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &carried::XRestore64<'_>,
    ) -> Result<()> {
        (self.register_bits == 64).then_some(()).ok_or_else(|| {
            error!(
                InvalidInput,
                "XRestore64 requires its complete register width"
            )
        })?;
        self.registers
            .get(usize::from(operands.answer.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.emitted_slots.insert(operands.slot);
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text(
            "                if (private_valid[call_depth*PRIVATE_SLOTS + PRIVATE_SLOT_",
        )?;
        sink.decimal(u64::from(operands.slot.index))?;
        sink.text("]) begin\n                    ")?;
        sink.register(operands.answer.register)?;
        sink.text(
            " <= private_values[call_depth * PRIVATE_SLOTS + PRIVATE_SLOT_",
        )?;
        sink.decimal(u64::from(operands.slot.index))?;
        sink.text("];\n                    pc <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position) + 1)?;
        sink.text(";\n                end else begin\n                    trapped <= 1'b1;\n                    trap_kind <= 8'd1;\n                    done <= 1'b1;\n                end\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(&mut self, operands: &carried::Bswap32<'_>) -> Result<()> {
        (self.register_bits >= 32).then_some(()).ok_or_else(|| {
            error!(InvalidInput, "Bswap32 requires its complete register width")
        })?;
        self.registers
            .get(usize::from(operands.into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.from.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text("                ")?;
        sink.register(operands.into.register)?;
        sink.text(" <= {32'd0, ")?;
        sink.register(operands.from.register)?;
        sink.text("[7:0], ")?;
        sink.register(operands.from.register)?;
        sink.text("[15:8], ")?;
        sink.register(operands.from.register)?;
        sink.text("[23:16], ")?;
        sink.register(operands.from.register)?;
        sink.text("[31:24]};\n                pc <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position) + 1)?;
        sink.text(";\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_Bswap64(&mut self, operands: &carried::Bswap64<'_>) -> Result<()> {
        (self.register_bits >= 64).then_some(()).ok_or_else(|| {
            error!(InvalidInput, "Bswap64 requires its complete register width")
        })?;
        self.registers
            .get(usize::from(operands.into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.from.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.opened.ok_or_else(|| {
            error!(InvalidInput, "no record is open for emission")
        })?;
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is too small")
        })?;
        let mut sink = Sink::new(room);
        sink.text("            ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position))?;
        sink.text(": begin\n")?;
        sink.text("                ")?;
        sink.register(operands.into.register)?;
        sink.text(" <= {")?;
        sink.register(operands.from.register)?;
        sink.text("[7:0], ")?;
        sink.register(operands.from.register)?;
        sink.text("[15:8], ")?;
        sink.register(operands.from.register)?;
        sink.text("[23:16], ")?;
        sink.register(operands.from.register)?;
        sink.text("[31:24], ")?;
        sink.register(operands.from.register)?;
        sink.text("[39:32], ")?;
        sink.register(operands.from.register)?;
        sink.text("[47:40], ")?;
        sink.register(operands.from.register)?;
        sink.text("[55:48], ")?;
        sink.register(operands.from.register)?;
        sink.text("[63:56]};\n                pc <= ")?;
        sink.sized_decimal(self.address_bits, u64::from(self.position) + 1)?;
        sink.text(";\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("if (({1'b0, ")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text("} + {1'b0, ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            sink.text("}) > ")?;
            sink.sized_hexadecimal(33, u64::from(u32::MAX))?;
            sink.text(") begin")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("trapped <= 1'b1;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("trap_kind <= ")?;
            sink.sized_decimal(
                8,
                u64::from(
                    ::polyasm_format::fault::Fault::Overflow.reason().code(),
                ),
            )?;
            sink.text(";")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("status <= {XLEN{1'b1}};")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("done <= 1'b1;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("end else begin")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.register(operands.into.register)?;
            sink.text(" <= ")?;
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::register(sink, operands.rhs.register, 32, 64, false)?;
            crate::rtl::fill_end(sink, 32)?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 2,
                position + 1,
            )?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("end")?;
            sink.newline()?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("if (({1'b0, ")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text("} + {1'b0, ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            sink.text("}) > ")?;
            sink.sized_hexadecimal(65, u64::MAX)?;
            sink.text(") begin")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("trapped <= 1'b1;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("trap_kind <= ")?;
            sink.sized_decimal(
                8,
                u64::from(
                    ::polyasm_format::fault::Fault::Overflow.reason().code(),
                ),
            )?;
            sink.text(";")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("status <= {XLEN{1'b1}};")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("done <= 1'b1;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("end else begin")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.register(operands.into.register)?;
            sink.text(" <= ")?;
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::register(sink, operands.rhs.register, 64, 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 2,
                position + 1,
            )?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("end")?;
            sink.newline()?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        bail!(Unsupported, "this Verilog design has no XMulHi64S unit")
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        bail!(Unsupported, "this Verilog design has no XMulHi64U unit")
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.from.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        bail!(Unsupported, "this Verilog design has no Xbmask32 unit")
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.registers
            .get(usize::from(operands.from.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        bail!(Unsupported, "this Verilog design has no Xbmask64 unit")
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16BeU32O32 unit"
        )
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16BeS32O32 unit"
        )
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad32BeO32 unit")
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad64BeO32 unit")
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore16BeO32 unit")
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore32BeO32 unit")
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore64BeO32 unit")
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fload32BeO32 unit")
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fload64BeO32 unit")
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fstore32BeO32 unit")
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fstore64BeO32 unit")
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fload32LeO32 unit")
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fload64LeO32 unit")
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fstore32LeO32 unit")
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fstore64LeO32 unit")
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fload32LeO64 unit")
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fload64LeO64 unit")
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fstore32LeO64 unit")
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fstore64LeO64 unit")
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fload32LeZ unit")
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fload64LeZ unit")
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fstore32LeZ unit")
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fstore64LeZ unit")
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fload32LeG32 unit")
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fload64LeG32 unit")
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fstore32LeG32 unit")
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fstore64LeG32 unit")
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VLoad128O32 unit")
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no Vstore128LeO32 unit"
        )
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VLoad128Z unit")
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Vstore128LeZ unit")
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VLoad128G32 unit")
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no Vstore128LeG32 unit"
        )
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fmov unit")
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Vmov unit")
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no BitcastIntFromFloat32 unit"
        )
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no BitcastIntFromFloat64 unit"
        )
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no BitcastFloatFromInt32 unit"
        )
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no BitcastFloatFromInt64 unit"
        )
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no FConst32 unit")
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no FConst64 unit")
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Feq32 unit")
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fneq32 unit")
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Flt32 unit")
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Flteq32 unit")
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Feq64 unit")
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fneq64 unit")
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Flt64 unit")
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Flteq64 unit")
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no FSelect32 unit")
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no FSelect64 unit")
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no F32FromF64 unit")
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no F64FromF32 unit")
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no F32FromX32S unit")
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no F32FromX32U unit")
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no F32FromX64S unit")
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no F32FromX64U unit")
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no F64FromX32S unit")
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no F64FromX32U unit")
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no F64FromX64S unit")
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no F64FromX64U unit")
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no X32FromF32S unit")
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no X32FromF32U unit")
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no X32FromF64S unit")
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no X32FromF64U unit")
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no X64FromF32S unit")
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no X64FromF32U unit")
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no X64FromF64S unit")
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no X64FromF64U unit")
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no X32FromF32SSat unit"
        )
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no X32FromF32USat unit"
        )
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no X32FromF64SSat unit"
        )
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no X32FromF64USat unit"
        )
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no X64FromF32SSat unit"
        )
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no X64FromF32USat unit"
        )
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no X64FromF64SSat unit"
        )
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no X64FromF64USat unit"
        )
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no FCopySign32 unit")
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no FCopySign64 unit")
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fadd32 unit")
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fsub32 unit")
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fmul32 unit")
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fdiv32 unit")
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fmaximum32 unit")
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fminimum32 unit")
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Ftrunc32 unit")
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Ffloor32 unit")
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fceil32 unit")
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fnearest32 unit")
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fsqrt32 unit")
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fneg32 unit")
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fabs32 unit")
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fadd64 unit")
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fsub64 unit")
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fmul64 unit")
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fdiv64 unit")
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fmaximum64 unit")
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fminimum64 unit")
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Ftrunc64 unit")
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Ffloor64 unit")
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fceil64 unit")
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fnearest64 unit")
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fsqrt64 unit")
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fneg64 unit")
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Fabs64 unit")
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Vconst128 unit")
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VLoad8x8SZ unit")
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VLoad8x8UZ unit")
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VLoad16x4LeSZ unit")
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VLoad16x4LeUZ unit")
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VLoad32x2LeSZ unit")
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VLoad32x2LeUZ unit")
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XExtractV8x16 unit")
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XExtractV16x8 unit")
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XExtractV32x4 unit")
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XExtractV64x2 unit")
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no FExtractV32x4 unit")
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no FExtractV64x2 unit")
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VInsertX8 unit")
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VInsertX16 unit")
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VInsertX32 unit")
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VInsertX64 unit")
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VInsertF32 unit")
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VInsertF64 unit")
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VShuffle unit")
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Xadd128 unit")
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Xsub128 unit")
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Xwidemul64S unit")
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Xwidemul64U unit")
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("if (phase + 32'd1 >= ATOMIC_CYCLES) begin")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("phase <= 32'd0;")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 2,
                position + 1,
            )?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("end else begin")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 2)?;
            sink.text("phase <= phase + 32'd1;")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("end")?;
            sink.newline()?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorSplat8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorLoadX128 unit"
        )
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorStoreX128 unit"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorCompareEq8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VectorAndX128 unit")
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VectorOrX128 unit")
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorBitmask8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorSwizzle8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShiftLeft8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShiftRightUnsigned8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShiftRightSigned8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShuffle8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorCompareSlt8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorCompareSlteq8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorCompareUlt8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorCompareUlteq8X128 unit"
        )
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorSplat8X256 unit"
        )
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorLoadX256 unit"
        )
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorStoreX256 unit"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorCompareEq8X256 unit"
        )
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VectorAndX256 unit")
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VectorOrX256 unit")
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorBitmask8X256 unit"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorSwizzle8X256 unit"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShiftLeft8X256 unit"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShiftRightUnsigned8X256 unit"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShiftRightSigned8X256 unit"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShuffle8X256 unit"
        )
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorSplat8X512 unit"
        )
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorLoadX512 unit"
        )
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorStoreX512 unit"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorCompareEq8X512 unit"
        )
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VectorAndX512 unit")
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VectorOrX512 unit")
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorBitmask8X512 unit"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorSwizzle8X512 unit"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShiftLeft8X512 unit"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShiftRightUnsigned8X512 unit"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShiftRightSigned8X512 unit"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no VectorShuffle8X512 unit"
        )
    }

    #[inline]
    fn emit_VectorLoadX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design carries zero VectorLoadX128O64 units"
        )
    }

    #[inline]
    fn emit_VectorStoreX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design carries zero VectorStoreX128O64 units"
        )
    }

    #[inline]
    fn emit_VectorLoadX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design carries zero VectorLoadX256O64 units"
        )
    }

    #[inline]
    fn emit_VectorStoreX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design carries zero VectorStoreX256O64 units"
        )
    }

    #[inline]
    fn emit_VectorLoadX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design carries zero VectorLoadX512O64 units"
        )
    }

    #[inline]
    fn emit_VectorStoreX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design carries zero VectorStoreX512O64 units"
        )
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad8U32O64 unit")
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad8S32O64 unit")
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeU32O64 unit"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeS32O64 unit"
        )
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad32LeO64 unit")
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad64LeO64 unit")
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore8O64 unit")
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore16LeO64 unit")
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore32LeO64 unit")
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore64LeO64 unit")
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad8U32G64 unit")
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad8S32G64 unit")
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeU32G64 unit"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeS32G64 unit"
        )
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad32LeG64 unit")
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad64LeG64 unit")
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore8G64 unit")
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore16LeG64 unit")
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore32LeG64 unit")
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore64LeG64 unit")
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad32LeS64G32 unit"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad32LeS64G32Bne unit"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad32LeS64O64 unit"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad32LeS64G64 unit"
        )
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad32BeS64O32 unit"
        )
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no VectorXorX128 unit")
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad8U32X32 unit")
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad8S32X32 unit")
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeU32X32 unit"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeS32X32 unit"
        )
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad32LeX32 unit")
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad64LeX32 unit")
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad32LeS64X32 unit"
        )
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore8X32 unit")
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore16LeX32 unit")
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore32LeX32 unit")
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore64LeX32 unit")
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad8U32X64 unit")
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad8S32X64 unit")
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeU32X64 unit"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad16LeS32X64 unit"
        )
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad32LeX64 unit")
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XLoad64LeX64 unit")
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no XLoad32LeS64X64 unit"
        )
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore8X64 unit")
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore16LeX64 unit")
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore32LeX64 unit")
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no XStore64LeX64 unit")
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        for register in [
            operands.destination.register,
            operands.source.register,
            operands.count.register,
        ] {
            self.register(register)?;
        }
        self.arm(|sink, options, position| {
            crate::bulk::copy(
                sink,
                options,
                position,
                operands.destination.register,
                operands.source.register,
                operands.count.register,
            )
        })
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no MemoryMove unit")
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no MemorySet unit")
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no MemoryCompare unit")
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no MemoryCopy8 unit")
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no MemoryCopy64 unit")
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no DataAddress unit")
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no FunctionAddress unit"
        )
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.register(operands.lhs.register)?;
            sink.text(" <= ")?;
            crate::rtl::fill(sink, 32)?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::constant(sink, i64::from(operands.by), 32, false)?;
            crate::rtl::fill_end(sink, 32)?;
            sink.text(";")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("pc <= ((")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::constant(sink, i64::from(operands.by), 32, false)?;
            sink.text(") != ")?;
            sink.sized_hexadecimal(32, u64::from(operands.rhs))?;
            sink.text(") ? ")?;
            sink.sized_decimal(
                options.address_bits,
                u64::from(operands.landing),
            )?;
            sink.text(" : ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.register(operands.lhs.register)?;
            sink.text(" <= ")?;
            crate::rtl::fill(sink, 64)?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::constant(sink, i64::from(operands.by), 64, false)?;
            crate::rtl::fill_end(sink, 64)?;
            sink.text(";")?;
            sink.newline()?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.text("pc <= ((")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" + ")?;
            crate::rtl::constant(sink, i64::from(operands.by), 64, false)?;
            sink.text(") != ")?;
            sink.sized_hexadecimal(64, u64::from(operands.rhs))?;
            sink.text(") ? ")?;
            sink.sized_decimal(
                options.address_bits,
                u64::from(operands.landing),
            )?;
            sink.text(" : ")?;
            sink.sized_decimal(options.address_bits, u64::from(position) + 1)?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.register(operands.lhs.register)?;

            sink.text("[31:0]")?;
            sink.text(" <= ")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" + ")?;
            sink.sized_hexadecimal(32, u64::from(operands.rhs))?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                position + 1,
            )?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.register(operands.lhs.register)?;

            sink.text(" <= ")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" + ")?;
            sink.sized_hexadecimal(64, u64::from(operands.rhs))?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                position + 1,
            )?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.register(operands.lhs.register)?;

            sink.text("[31:0]")?;
            sink.text(" <= ")?;
            crate::rtl::register(sink, operands.lhs.register, 32, 64, false)?;
            sink.text(" & ")?;
            sink.sized_hexadecimal(32, u64::from(operands.rhs))?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                position + 1,
            )?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        self.registers
            .get(usize::from(operands.lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "the operand is outside the register file")
            })?;
        self.arm(|sink, options, position| {
            crate::rtl::arm(sink, options, position)?;
            sink.indent(crate::consts::ARM + 1)?;
            sink.register(operands.lhs.register)?;

            sink.text(" <= ")?;
            crate::rtl::register(sink, operands.lhs.register, 64, 64, false)?;
            sink.text(" & ")?;
            sink.sized_hexadecimal(64, u64::from(operands.rhs))?;
            sink.text(";")?;
            sink.newline()?;
            crate::rtl::transfer(
                sink,
                options,
                crate::consts::ARM + 1,
                position + 1,
            )?;
            crate::rtl::arm_end(sink)
        })
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no host-owned ePipe execution unit"
        )
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no runtime-work reader"
        )
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no runtime-work abort unit"
        )
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no runtime-work wake unit"
        )
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no current-work wake unit"
        )
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this Verilog design has no packet-context unit"
        )
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized, const REGISTERS: usize> Machine<P>
    for VerilogMachine<'_, REGISTERS>
{
    /// One selected step per step, because a selection carries names.
    ///
    /// Exact rather than generous: [`Emitter::select`] answers one emit for
    /// one step and this design writes one arm for one emit, so the emit
    /// count, the arm count and the step count are one number. That identity
    /// is what lets a transfer name an arm without anything measuring.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        let Bounding { program, record } = bounding;
        program.length(record).to_usize()
    }
}

/// Answers the integral picoseconds that conservatively cover one board
/// clock period.
#[inline]
fn clock_period_ps(clock_hz: u64) -> u32 {
    let picoseconds = 1_000_000_000_000_u64.div_ceil(clock_hz);
    u32::try_from(picoseconds).unwrap_or(u32::MAX)
}

/// Answers the guest's memory size as an address.
///
/// Ends with an error where a cast would truncate: a stack top read from a
/// truncated length would sit inside the memory, short of its end, and every
/// push would then overwrite what is there.
#[inline]
fn linear_length(linear: &[u8]) -> Result<u64> {
    u64::try_from(linear.len()).map_err(|_| {
        error!(OutOfMemory, "the guest memory outgrew its address space")
    })
}

/// Answers the register number one argument position names.
///
/// The host calling convention places arguments in the lowest registers in
/// order, so the position is the number. A position past the file ends with
/// an error, since it names a host call outside this design.
#[inline]
fn register_number(position: usize) -> Result<Register> {
    Register::EVERY.get(position).copied().ok_or_else(|| {
        error!(InvalidInput, "a host call names a register past the file")
    })
}

/// Answers this design's register-file width as [`Capabilities`] carries it.
///
/// The width is a `const` parameter and so a `usize`, and the capability
/// field is a `u32`. Saturating is right because the field is only ever
/// compared, and a design with more registers than the field names still has
/// at least that many.
#[inline]
fn register_width<const REGISTERS: usize>() -> u32 {
    u32::from_usize_or_max(REGISTERS)
}
