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

pub use crate::consts::HOST_CALL_WIDTH;
use crate::{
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
/// Three numbers (the byte the record's frames start at, how many bytes they
/// take, and the virtual size its program counters advance over), so the
/// machine is handed a table of them without either side naming a type the
/// other owns. This is the instruction memory image the design is loaded with.
pub type Body = [u32; 3];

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
pub struct VerilogMachine<'a, const REGISTERS: usize> {
    assembled: bool,
    board: &'static FpgaBoard,
    bodies: &'a [Body],
    code: &'a [u8],
    cycles: u64,
    emitted: usize,
    emitted_records: Vec<EmittedRecord>,
    frame_ceiling: u64,
    linear: &'a mut [u8],
    object: &'a mut [u8],
    opened: Option<u32>,
    opened_at: usize,
    opened_arms: usize,
    options: VerilogMachineOptions,
    private_depth: usize,
    private_slots: BTreeMap<Slot, [Option<u64>; CALL_DEPTH + 1]>,
    emitted_slots: BTreeSet<Slot>,
    position: u32,
    records: u32,
    registers: [u64; REGISTERS],
    retired: u64,
    stack: u64,
}

impl<'a, const REGISTERS: usize> VerilogMachine<'a, REGISTERS> {
    /// Loads this design with one instruction image and its memory.
    pub fn new(
        code: &'a [u8],
        bodies: &'a [Body],
        linear: &'a mut [u8],
        object: &'a mut [u8],
        options: VerilogMachineOptions,
    ) -> Result<Self> {
        for body in bodies {
            let end = usize::try_from(body[0])
                .ok()
                .and_then(|start| {
                    start.checked_add(usize::try_from(body[1]).ok()?)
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
        for body in bodies {
            let start = usize::try_from(body[0]).map_err(|_| {
                error!(InvalidInput, "body address exceeds the host")
            })?;
            let length = usize::try_from(body[1]).map_err(|_| {
                error!(InvalidInput, "body length exceeds the host")
            })?;
            for instruction in frames(&code[start..start + length], body[2])? {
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
        Ok(Self {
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
            options,
            private_depth: 0,
            private_slots,
            emitted_slots: BTreeSet::new(),
            position: 0,
            records: 0,
            registers: [0; REGISTERS],
            retired: 0,
            stack,
        })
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

    /// Answers how many records are emitted.
    #[inline]
    pub const fn emitted_records(&self) -> u32 {
        self.records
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
        let fragments = self.object[..self.emitted].to_vec();
        let mut sink = Sink::new(self.object);
        emit::module_open(
            &mut sink,
            emit::ModuleOpening {
                options: &self.options,
                record: None,
                registers: register_width::<REGISTERS>(),
                stack_top: linear_length(self.linear)?,
            },
        )?;
        for record in &self.emitted_records {
            sink.sized_decimal(
                self.options.address_bits,
                u64::from(record.record),
            )?;
            sink.text(": begin\ncase (pc)\n")?;
            sink.bytes_of(&fragments[record.arms.clone()])?;
            sink.text("default: begin trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1; end\nendcase\nend\n")?;
        }
        emit::module_close(&mut sink, &self.emitted_slots)?;
        self.emitted = sink.written();
        self.assembled = true;
        Ok(self.emitted)
    }

    /// Writes one arm of the record being emitted.
    fn arm(
        &mut self,
        write: impl FnOnce(&mut Sink<'_>, &VerilogMachineOptions, u32) -> Result<()>,
    ) -> Result<()> {
        if self.opened.is_none() {
            bail!(InvalidInput, "no record is open for emission")
        }
        let Self {
            emitted,
            object,
            options,
            position,
            ..
        } = self;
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

    /// Answers where the stack pointer register stands.
    #[inline]
    pub const fn stack(&self) -> u64 {
        self.stack
    }

    /// Answers what one instruction costs on the board lane it drove.
    fn cost(&self, port: Port) -> u64 {
        let class = match port {
            Port::None => InstructionClass::Integer,
            Port::Memory => InstructionClass::Memory,
            Port::Atomic => InstructionClass::Atomic,
            Port::Host => InstructionClass::Call,
            Port::Call => InstructionClass::Call,
            Port::Taken => InstructionClass::Control,
        };
        u64::from(self.board.cycles(class))
    }

    #[inline]
    fn floor(&self) -> Result<u64> {
        let length = linear_length(self.linear)?;
        Ok(length - self.options.stack_bytes.min(length))
    }

    fn body(&self, record: u32) -> Result<(&'a [u8], u32)> {
        let body = usize::try_from(record)
            .ok()
            .and_then(|record| self.bodies.get(record))
            .ok_or_else(|| error!(NotFound, "no record {record}"))?;
        let (Some(&start), Some(&length), Some(&code_size)) =
            (body.first(), body.get(1), body.get(2))
        else {
            bail!(InvalidData, "record {record} names no body window")
        };
        let (Some(start), Some(length)) =
            (usize::try_from(start).ok(), usize::try_from(length).ok())
        else {
            bail!(InvalidData, "record {record} names a body past the code")
        };
        let window = start
            .checked_add(length)
            .and_then(|end| self.code.get(start..end))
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
        self.registers
            .get(usize::from(index.number()))
            .copied()
            .ok_or_else(|| error!(InvalidInput, "no register {index:?}"))
    }

    fn set_register(&mut self, index: Register, value: u64) -> Result<()> {
        *self
            .registers
            .get_mut(usize::from(index.number()))
            .ok_or_else(|| error!(InvalidInput, "no register {index:?}"))? =
            value & bit_mask(self.options.register_bits);
        Ok(())
    }

    /// Answers what the combinational block would drive on `mem_address`.
    fn port_address(&self, fields: Fields) -> Result<usize> {
        let address = self
            .register(fields.regs[1])?
            .wrapping_add(fields.immediate.cast_unsigned())
            & bit_mask(self.options.address_bits);
        usize::try_from(address).map_err(|_| {
            error!(InvalidInput, "the guest named an address it has not")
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
        if bits > self.options.register_bits {
            bail!(
                Unsupported,
                "a {}-bit design cannot carry {bits}-bit {opcode:?}",
                self.options.register_bits
            )
        }
        let order = shape.order.unwrap_or(ByteOrder::Little);
        let old = self.port_read(fields, width, order)? & bit_mask(bits);
        match operation {
            AtomicOperation::Load => {
                if !matches!(shape.direction, MemoryDirection::Read) {
                    bail!(InvalidData, "{opcode:?} is not an atomic load")
                }
                self.set_register(fields.regs[0], old)?;
            }
            AtomicOperation::Store => {
                if !matches!(shape.direction, MemoryDirection::Write) {
                    bail!(InvalidData, "{opcode:?} is not an atomic store")
                }
                let operand = self.register(fields.regs[2])? & bit_mask(bits);
                self.port_write(fields, width, operand, order)?;
            }
            operation => {
                if !matches!(shape.direction, MemoryDirection::ReadModifyWrite)
                {
                    bail!(InvalidData, "{opcode:?} is not an atomic update")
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
            | Opcode::Call4) => {
                let count = match opcode {
                    Opcode::Call => 0,
                    Opcode::Call1 => 1,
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
            row @ (Opcode::StackAlloc32
            | Opcode::PushFrame
            | Opcode::PushFrameSave) => {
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
            row @ (Opcode::StackFree32
            | Opcode::PopFrame
            | Opcode::PopFrameRestore) => {
                let ceiling = self.frame_ceiling;
                self.stack = self
                    .stack
                    .checked_add(u64::from(select::framed(fields.aux, row)))
                    .filter(|stack| *stack <= ceiling)
                    .ok_or_else(|| {
                        error!(InvalidInput, "the guest freed what it had not")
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
    /// Answers what this design can be asked for.
    ///
    /// The preset for a synthesized design is the starting point and every
    /// correction below is one this emitter earns: it spells a divide as one
    /// arm, it has no fused compare-and-branch because a transfer here reads
    /// a register a comparison answers into ahead of it, and its file is as
    /// wide as the parameter it is built with, and no other design's width
    /// stands in for it.
    ///
    /// The timing is not a second opinion about the design. It is the selected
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
                address_bits: self.options.address_bits,
                data_bits: self.options.register_bits,
                memory_latency: memory.saturating_sub(1),
                reset_low: !self.options.reset_active_high,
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
            pointer_width: if self.options.address_bits > 32 {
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
            word_bytes: self.options.register_bits / u8::BITS,
            ..Capabilities::VERILOG
        }
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, record: u32) -> Result<u32> {
        #[cfg(feature = "tracing")]
        ::tracing::debug!(record, "starting a record");

        let mut current_record = record;
        let (mut body, mut code_size) = self.body(current_record)?;
        self.cycles = 0;
        let register_mask = bit_mask(self.options.register_bits);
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
                    (body, code_size) = self.body(current_record)?;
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
                    (body, code_size) = self.body(current_record)?;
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

    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { into, opcode } = selecting;
        select::banked(opcode.opcode())?;
        select::reached(opcode.opcode())?;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the arm this instruction becomes"
            )
        };
        *slot = select::flattened(opcode);
        Ok(1)
    }

    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        let mut sink = Sink::new(into);
        for (index, selected) in emits.iter().enumerate() {
            let Some(position) = u32::try_from_usize(index) else {
                bail!(
                    InvalidData,
                    "a selection holds more steps than an arm number counts"
                )
            };
            select::lower(
                &mut sink,
                &self.options,
                position,
                register_width::<REGISTERS>(),
                selected,
            )?;
        }
        Ok(sink.written())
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
        self.body(record)?;
        let stack_top = linear_length(self.linear)?;
        let Self {
            emitted,
            object,
            options,
            ..
        } = self;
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
            "this Verilog design cannot place record {} on {:?}",
            called.record,
            called.machine
        )
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        let Trapped { refusal, .. } = trapped;
        self.arm(|sink, options, position| {
            emit::trap(sink, options, position, refusal.code())
        })
    }

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let carried::Nop { .. } = operands;
        self.arm(emit::nop)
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
        sink.text(": begin\n")?;
        sink.text("                if (call_depth == 0) begin\n                    status <= x[0];\n                    done <= 1'b1;\n                end else begin\n                    private_valid[call_depth*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                    call_depth <= call_depth - 1;\n                    current_record <= return_record[call_depth - 1];\n                    pc <= return_pc[call_depth - 1];\n                    sp <= return_sp[call_depth - 1];\n                    frame_ceiling <= return_ceiling[call_depth - 1];\n                end\n            end\n")?;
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
        sink.text(": begin\n")?;
        sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position) + 1,
        )?;
        sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        private_valid[(call_depth + 1)*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                        current_record <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(operands.record),
        )?;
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
        sink.text(": begin\n")?;
        sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position) + 1,
        )?;
        sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        private_valid[(call_depth + 1)*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                        current_record <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(operands.record),
        )?;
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
        sink.text(": begin\n")?;
        sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position) + 1,
        )?;
        sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        private_valid[(call_depth + 1)*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                        current_record <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(operands.record),
        )?;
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
        sink.text(": begin\n")?;
        sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position) + 1,
        )?;
        sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        private_valid[(call_depth + 1)*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                        current_record <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(operands.record),
        )?;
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
        sink.text(": begin\n")?;
        sink.text("                if (phase + 32'd1 >= CALL_CYCLES) begin\n                    phase <= 32'd0;\n                    if (call_depth >= CALL_DEPTH) begin\n                        trapped <= 1'b1;\n                        trap_kind <= 8'd1;\n                        done <= 1'b1;\n                    end else begin\n                        return_record[call_depth] <= current_record;\n                        return_pc[call_depth] <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position) + 1,
        )?;
        sink.text(";\n                        return_sp[call_depth] <= sp;\n                        return_ceiling[call_depth] <= frame_ceiling;\n                        frame_ceiling <= sp;\n                        call_depth <= call_depth + 1;\n                        private_valid[(call_depth + 1)*PRIVATE_SLOTS +: PRIVATE_SLOTS] <= {PRIVATE_SLOTS{1'b0}};\n                        current_record <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(operands.record),
        )?;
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
        self.arm(|sink, options, position| {
            emit::jump(sink, options, position, operands.target)
        })
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIf.tag()),
                operands.condition.register,
                operands.condition.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfNot.tag()),
                operands.condition.register,
                operands.condition.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXeq32.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXneq32.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslt32.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslteq32.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXult32.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXulteq32.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXeq64.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXneq64.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslt64.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslteq64.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXult64.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXulteq64.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXeq32I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs.cast_signed()),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXeq32I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXneq32I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXneq32I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslt32I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslt32I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgt32I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgt32I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslteq32I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslteq32I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgteq32I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgteq32I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXult32U8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXult32U32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXulteq32U8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXulteq32U32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugt32U8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugt32U32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugteq32U8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugteq32U32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXeq64I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXeq64I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs.cast_signed()),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXneq64I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXneq64I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslt64I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslt64I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgt64I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgt64I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslteq64I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXslteq64I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgteq64I8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgteq64I32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXult64U8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXult64U32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXulteq64U8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXulteq64U32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugt64U8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugt64U32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugteq64U8.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugteq64U32.tag()),
                operands.lhs.register,
                operands.lhs.register,
                i64::from(operands.rhs),
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this Verilog design has no jump-table selector"
        )
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::moved(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operands.into.register,
                0,
            )
        })
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operands.into.register,
                1,
            )
        })
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operands.into.register,
                i64::from(operands.immediate).cast_unsigned(),
            )
        })
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operands.into.register,
                i64::from(operands.immediate).cast_unsigned(),
            )
        })
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operands.into.register,
                i64::from(operands.immediate).cast_unsigned(),
            )
        })
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operands.into.register,
                operands.immediate.cast_unsigned(),
            )
        })
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xadd32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xadd32U8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xadd32U32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xadd64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xadd64U8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xadd64U32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::multiply_add(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmadd32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                operands.addend.register,
            )
        })
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::multiply_add(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmadd64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                operands.addend.register,
            )
        })
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xsub32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xsub32U8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xsub32U32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xsub64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xsub64U8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xsub64U32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XMul32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmul32S8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmul32S32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XMul64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmul64S8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmul64S32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xctz32.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xctz64.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xclz32.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xclz64.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xpopcnt32.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xpopcnt64.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xrotl32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xrotl64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xrotr32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xrotr64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshl32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshr32S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshr32U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshl64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshr64S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshr64U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshl32U6.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.by),
            )
        })
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshr32SU6.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.by),
            )
        })
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshr32UU6.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.by),
            )
        })
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshl64U6.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.by),
            )
        })
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshr64SU6.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.by),
            )
        })
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xshr64UU6.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.by),
            )
        })
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xneg32.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xneg64.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xeq64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xneq64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xslt64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xslteq64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xult64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xulteq64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xeq32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xneq32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xslt32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xslteq32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xult32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xulteq32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad8U32O32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad8S32O32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad16LeU32O32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad16LeS32O32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad32LeO32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad64LeO32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XStore8O32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XStore16LeO32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XStore32LeO32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XStore64LeO32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad8U32Z.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad8S32Z.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad16LeU32Z.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad16LeS32Z.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad32LeZ.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad64LeZ.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XStore8Z.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XStore16LeZ.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XStore32LeZ.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XStore64LeZ.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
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
        let carried::PushFrame { .. } = operands;
        self.arm(|sink, options, position| {
            emit::frame(sink, options, position, 0, true)
        })
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let carried::PopFrame { .. } = operands;
        self.arm(|sink, options, position| {
            emit::frame(sink, options, position, 0, false)
        })
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::frame(
                sink,
                options,
                position,
                operands.extent.map(NonZeroU32::get).unwrap_or(0),
                true,
            )
        })
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::frame(
                sink,
                options,
                position,
                operands.extent.map(NonZeroU32::get).unwrap_or(0),
                false,
            )
        })
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::frame(sink, options, position, operands.word, true)
        })
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::frame(sink, options, position, operands.word, false)
        })
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Zext8.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Zext16.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Zext32.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Sext8.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Sext16.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Sext32.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XAbs32.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XAbs64.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XDiv32S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XDiv64S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XDiv32U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XDiv64U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XRem32S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XRem64S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XRem32U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XRem64U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XBand32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xband32S8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xband32S32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XBand64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xband64S8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xband64S32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XBor32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xbor32S8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xbor32S32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XBor64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xbor64S8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xbor64S32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XBxor32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xbxor32S8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xbxor32S32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XBxor64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xbxor64S8.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xbxor64S32.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.immediate),
            )
        })
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XBnot32.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XBnot64.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmin32U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmin32S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmax32U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmax32S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmin64U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmin64S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmax64U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xmax64S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::conditional_move(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XSelect32.tag()),
                operands.into.register,
                operands.condition.register,
                operands.if_true.register,
                operands.if_false.register,
            )
        })
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::conditional_move(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XSelect64.tag()),
                operands.into.register,
                operands.condition.register,
                operands.if_true.register,
                operands.if_false.register,
            )
        })
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.arm(|sink, options, position| {
            emit::trap(
                sink,
                options,
                position,
                ::polyasm_format::fault::Refusal::Trap.code(),
            )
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
            emit::host_call(sink, options, position, ordinal)
        })
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no Xpcadd unit")
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::frame_pointer(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operands.into.register,
            )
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
        (self.options.register_bits >= 16)
            .then_some(())
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Bswap16 requires its complete register width"
                )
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
        sink.text(": begin\n")?;
        sink.text("                ")?;
        sink.register(operands.into.register)?;
        sink.text(" <= {48'd0, ")?;
        sink.register(operands.from.register)?;
        sink.text("[7:0], ")?;
        sink.register(operands.from.register)?;
        sink.text("[15:8]};\n                pc <= ")?;
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position) + 1,
        )?;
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
        (self.options.register_bits == 64)
            .then_some(())
            .ok_or_else(|| {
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position) + 1,
        )?;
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
        (self.options.register_bits == 64)
            .then_some(())
            .ok_or_else(|| {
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position) + 1,
        )?;
        sink.text(";\n                end else begin\n                    trapped <= 1'b1;\n                    trap_kind <= 8'd1;\n                    done <= 1'b1;\n                end\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(&mut self, operands: &carried::Bswap32<'_>) -> Result<()> {
        (self.options.register_bits >= 32)
            .then_some(())
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Bswap32 requires its complete register width"
                )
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position) + 1,
        )?;
        sink.text(";\n            end\n")?;
        self.emitted += sink.written();
        self.position += 1;
        Ok(())
    }

    #[inline]
    fn emit_Bswap64(&mut self, operands: &carried::Bswap64<'_>) -> Result<()> {
        (self.options.register_bits >= 64)
            .then_some(())
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Bswap64 requires its complete register width"
                )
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position),
        )?;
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
        sink.sized_decimal(
            self.options.address_bits,
            u64::from(self.position) + 1,
        )?;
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
        self.arm(|sink, options, position| {
            emit::overflowing_add(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xadd32UoverflowTrap.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::overflowing_add(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xadd64UoverflowTrap.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XMulHi64S.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XMulHi64U.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xbmask32.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xbmask64.tag()),
                operands.into.register,
                operands.from.register,
            )
        })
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
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicLoadI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicLoadI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicLoadI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicLoadI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicLoadI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicLoadI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicLoadI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicStoreI8.tag()),
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicStoreI16Little.tag()),
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicStoreI16Big.tag()),
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicStoreI32Little.tag()),
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicStoreI32Big.tag()),
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicStoreI64Little.tag()),
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic_store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicStoreI64Big.tag()),
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicCompareAndSwapI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicCompareAndSwapI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicCompareAndSwapI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicCompareAndSwapI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicCompareAndSwapI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicCompareAndSwapI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicCompareAndSwapI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAddI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAddI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAddI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAddI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAddI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAddI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAddI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSubI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSubI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSubI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSubI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSubI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSubI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSubI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAndI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAndI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAndI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAndI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAndI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAndI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicAndI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicNandI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicNandI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicNandI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicNandI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicNandI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicNandI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicNandI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicOrI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicOrI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicOrI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicOrI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicOrI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicOrI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicOrI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicXorI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicXorI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicXorI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicXorI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicXorI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicXorI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicXorI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicExchangeI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicExchangeI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicExchangeI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicExchangeI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicExchangeI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicExchangeI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicExchangeI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMinI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMinI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMinI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMinI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMinI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMinI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMinI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMaxI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMaxI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMaxI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMaxI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMaxI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMaxI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicSignedMaxI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMinI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMinI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMinI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMinI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMinI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMinI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMinI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMaxI8.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMaxI16Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMaxI16Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMaxI32Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMaxI32Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMaxI64Little.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::atomic(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::AtomicUnsignedMaxI64Big.tag()),
                operands.into.register,
                operands.base.register,
                i64::from(operands.displacement),
                operands.operand.register,
            )
        })
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let carried::AtomicFence { .. } = operands;
        self.arm(|sink, options, position| {
            emit::atomic_fence(sink, options, position)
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
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad32LeS64O32.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XLoad32LeS64Z.tag()),
                operands.value.register,
                operands.base.register,
                i64::from(operands.displacement),
            )
        })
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
    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xsgt32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xsgteq32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xugt32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xugteq32.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xsgt64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xsgteq64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xugt64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xugteq64.tag()),
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgt32.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgteq32.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugt32.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugteq32.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgt64.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXsgteq64.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugt64.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::BrIfXugteq64.tag()),
                operands.lhs.register,
                operands.rhs.register,
                0,
                operands.target,
            )
        })
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this Verilog design has no MemoryCopy unit")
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
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xlowbits32U6.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.by),
            )
        })
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xlowbits64U6.tag()),
                operands.into.register,
                operands.from.register,
                i64::from(operands.by),
            )
        })
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::stepped_add(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XaddBrIfXneq32I32.tag()),
                operands.lhs.register,
                i64::from(operands.by),
                operands.rhs,
                operands.landing,
            )
        })
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::stepped_add(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::XaddBrIfXneq64I32.tag()),
                operands.lhs.register,
                i64::from(operands.by),
                operands.rhs,
                operands.landing,
            )
        })
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::accumulate_add(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xacc32U32.tag()),
                operands.lhs.register,
                operands.rhs,
            )
        })
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::accumulate_add(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xacc64U32.tag()),
                operands.lhs.register,
                operands.rhs,
            )
        })
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::accumulate_and(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xand32U32.tag()),
                operands.lhs.register,
                operands.rhs,
            )
        })
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::accumulate_and(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                u32::from(Opcode::Xand64U32.tag()),
                operands.lhs.register,
                operands.rhs,
            )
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
/// Refuses rather than truncating: a stack top read from a truncated length
/// would sit inside the memory, short of its end, and every push would
/// then overwrite what is there.
#[inline]
fn linear_length(linear: &[u8]) -> Result<u64> {
    u64::try_from(linear.len()).map_err(|_| {
        error!(OutOfMemory, "the guest memory outgrew its address space")
    })
}

/// Answers the register number one argument position names.
///
/// The host calling convention places arguments in the lowest registers in
/// order, so the position is the number. It refuses rather than truncating
/// because a position past the file is a host call this design cannot make.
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
