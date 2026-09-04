//! The [`Machine`] a synthesized Verilog design is.
//!
//! The emitted design is one always-block per record over a `case (pc)`,
//! with a combinational block driving the memory port and the host-call
//! handshake. This is that design evaluated in software: one pass of the
//! loop below is one clock edge of the emitted block, so what the counter
//! answers is the cycle count the design would take.
//!
//! Nothing here allocates. Every buffer is a fixed array or a slice the
//! caller lends, which is the same discipline the hardware works under.

use ::polyasm_format::{
    executable::{Instruction, Opcode, OperandLayout},
    ir::{Program, Step},
    syscall::{self, Id},
    transfer::calls,
};
use ::polytime_core::{
    Result,
    capability::{
        Capabilities, Context, Design as VerilogDesign,
        Instructions as Available, Timing,
    },
    environment::Environment,
    machine::{Emitter, Machine},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

pub use crate::consts::HOST_CALL_WIDTH;
use crate::{
    consts::RESULT_REGISTER,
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
    Done(u32),
    /// The program counter the next edge reads.
    Pc(u32),
}

/// Which port one instruction drove, which is what decides its stall.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Port {
    /// Nothing outside the register file is touched.
    None,
    /// The memory port is driven.
    Memory,
    /// The host handshake is driven.
    Host,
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
/// Starting a record is the design's reset: the file goes to zero, the stack
/// pointer to the top of memory and the cycle counter to nothing, so what
/// the counter answers is the cost of that record alone.
pub struct VerilogMachine<'a, const REGISTERS: usize> {
    bodies: &'a [Body],
    code: &'a [u8],
    cycles: u64,
    emitted: usize,
    linear: &'a mut [u8],
    object: &'a mut [u8],
    opened: Option<u32>,
    opened_at: usize,
    options: VerilogMachineOptions,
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
        let stack = linear_length(linear)?;
        Ok(Self {
            bodies,
            code,
            cycles: 0,
            emitted: 0,
            linear,
            object,
            opened: None,
            opened_at: 0,
            options,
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

    /// Answers how many records are emitted.
    #[inline]
    pub const fn emitted_records(&self) -> u32 {
        self.records
    }

    /// Writes the module every emitted record is reached through.
    ///
    /// A record is a module of its own, so what selects between them is
    /// written once every record is closed rather than by any one of
    /// them.
    pub fn emit_top(&mut self) -> Result<usize> {
        if self.opened.is_some() {
            bail!(InvalidInput, "a record is still open for emission")
        }
        let stack_top = linear_length(self.linear)?;
        let records = self.records;
        let Self {
            emitted,
            object,
            options,
            ..
        } = self;
        let before = *emitted;
        let Some(room) = object.get_mut(before..) else {
            bail!(StorageFull, "the object buffer is too small")
        };
        let mut sink = Sink::new(room);
        emit::top(
            &mut sink,
            options,
            records,
            register_width::<REGISTERS>(),
            stack_top,
        )?;
        *emitted += sink.written();
        Ok(*emitted - before)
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

    /// Answers what one instruction costs on the port it drove.
    fn cost(&self, port: Port) -> u64 {
        let stall = match port {
            Port::None => 0,
            Port::Memory => self.options.memory_cycles,
            Port::Host => self.options.host_call_cycles,
            Port::Taken => self.options.branch_cycles,
        };
        self.options.instruction_cycles.saturating_add(stall)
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
    fn register(&self, index: u8) -> Result<u64> {
        self.registers
            .get(usize::from(index))
            .copied()
            .ok_or_else(|| error!(InvalidInput, "no register x{index}"))
    }

    fn set_register(&mut self, index: u8, value: u64) -> Result<()> {
        *self
            .registers
            .get_mut(usize::from(index))
            .ok_or_else(|| error!(InvalidInput, "no register x{index}"))? =
            value;
        Ok(())
    }

    /// Answers what the combinational block would drive on `mem_address`.
    fn port_address(&self, fields: Fields) -> Result<usize> {
        let base = self.register(fields.regs[1])?;
        i64::try_from(base)
            .ok()
            .and_then(|base| base.checked_add(fields.immediate))
            .and_then(|address| usize::try_from(address).ok())
            .ok_or_else(|| {
                error!(InvalidInput, "the guest named an address it has not")
            })
    }

    fn port_read(&self, fields: Fields, width: usize) -> Result<u64> {
        let address = self.port_address(fields)?;
        let cell = self
            .linear
            .get(address..address.saturating_add(width))
            .ok_or_else(|| {
                error!(InvalidInput, "the guest addressed past its memory")
            })?;
        let mut value = 0;
        for (index, byte) in cell.iter().enumerate() {
            value |= u64::from(*byte) << (index * 8);
        }
        Ok(value)
    }

    fn port_write(
        &mut self,
        fields: Fields,
        width: usize,
        value: u64,
    ) -> Result<()> {
        let address = self.port_address(fields)?;
        let cell = self
            .linear
            .get_mut(address..address.saturating_add(width))
            .ok_or_else(|| {
                error!(InvalidInput, "the guest addressed past its memory")
            })?;
        let written = value.to_le_bytes();
        for (byte, value) in cell.iter_mut().zip(written) {
            *byte = value;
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
        let answered = Environment::call(self, u32::from(id), carried, room)?;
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
                    Edge::Done(u32::from_le_bytes([
                        first, second, third, fourth,
                    ])),
                    Port::None,
                ))
            }
            Opcode::Trap => bail!(Interrupted, "the record trapped"),
            Opcode::Xzero => {
                self.set_register(first, 0)?;
                Ok((Edge::Pc(next), Port::None))
            }
            Opcode::Xone => {
                self.set_register(first, 1)?;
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
                let ceiling = linear_length(self.linear)?;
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
            opcode => {
                if let Some(shape) = access(opcode) {
                    let width = usize::try_from(shape.width).map_err(|_| {
                        error!(InvalidInput, "an access is wider than memory")
                    })?;
                    if shape.load {
                        let read = self.port_read(fields, width)?;
                        self.set_register(
                            first,
                            widen(read, shape.width * 8, shape.signed),
                        )?;
                    } else {
                        let value = self.register(first)?;
                        self.port_write(fields, width, value)?;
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
                    OperandLayout::PackedU6 => Some(u64::from(third)),
                    OperandLayout::TwoRegistersI8
                    | OperandLayout::TwoRegistersU8
                    | OperandLayout::TwoRegistersU32 => Some(
                        select::folded(fields.immediate, fields.aux, opcode)?
                            .cast_unsigned(),
                    ),
                    _ => Some(self.register(third)?),
                };
                let accumulated = match opcode.operand_layout() {
                    OperandLayout::FourRegisters => {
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
    /// The timing is not a second opinion about the design. It is the same
    /// options the cycle counter charges, so what a backend schedules for and
    /// what [`VerilogMachine::cycles`] answers cannot disagree.
    fn capabilities(&self) -> Capabilities {
        let scalar = cycles_of(self.options.instruction_cycles);
        let memory =
            scalar.saturating_add(cycles_of(self.options.memory_cycles));
        Capabilities {
            context: Context::None,
            requires: crate::consts::REQUIRES,
            design: Some(VerilogDesign {
                address_bits: self.options.address_bits,
                data_bits: self.options.register_bits,
                memory_latency: cycles_of(self.options.memory_cycles),
                reset_low: !self.options.reset_active_high,
                ..Capabilities::VERILOG.design.unwrap_or_default()
            }),
            held_registers: register_width::<REGISTERS>(),
            instructions: Capabilities::VERILOG
                .instructions
                .difference(Available::FUSED_BRANCH)
                .union(Available::INTEGER_DIVIDE),
            pointer_width: if self.options.address_bits > 32 {
                64
            } else {
                32
            },
            timing: Some(Timing {
                call: 0,
                divide: scalar,
                host: scalar
                    .saturating_add(cycles_of(self.options.host_call_cycles)),
                load: memory,
                multiply: scalar,
                scalar,
                store: memory,
                taken_branch: cycles_of(self.options.branch_cycles),
                ..match Capabilities::VERILOG.timing {
                    Some(timing) => timing,
                    None => Timing::default(),
                }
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

        let (body, code_size) = self.body(record)?;
        self.cycles = 0;
        self.registers = [0; REGISTERS];
        self.retired = 0;
        self.stack = linear_length(self.linear)?;
        let mut cursor = frames(body, code_size)?;
        let mut pc: u32 = 0;
        loop {
            let frame = cursor.next().ok_or_else(|| {
                error!(InvalidData, "record {record} ran off its own end")
            })?;
            let next = pc.checked_add(u32::from(frame.advance())).ok_or_else(
                || error!(InvalidData, "record {record} outran its counter"),
            )?;
            let (edge, port) = self.edge(frame, pc, next)?;
            self.cycles = self.cycles.saturating_add(self.cost(port));
            self.retired += 1;
            match edge {
                Edge::Done(status) => return Ok(status),
                Edge::Pc(target) => {
                    if target != next {
                        cursor = seek(body, code_size, target)?;
                    }
                    pc = target;
                }
            }
        }
    }

    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize> {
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
            Id::RuntimeCurrentId => {
                answers[0] = u64::from(self.options.identity);
                Ok(1)
            }
            Id::RuntimeCurrentWake | Id::RuntimeWake => Ok(0),
            Id::TimeSleepRaw => {
                answers[0] = 0;
                Ok(1)
            }
            Id::RuntimeAbort => {
                bail!(Interrupted, "the guest asked this design to stop")
            }
            id => bail!(Unsupported, "this design serves no {id:?}"),
        }
    }
}

impl<const REGISTERS: usize> Emitter for VerilogMachine<'_, REGISTERS> {
    /// One PolyASM step, named rather than spelled.
    ///
    /// A selection carries what a step carries: an operation tag, the guest
    /// registers, the two immediates, the step a transfer names and the
    /// guest's own program counter. Nothing positional is in it, because an
    /// arm number here is a step index and the selection holds that as the
    /// emit's own place in it.
    type Emit = Selected;

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    /// Selects the arm one step becomes, weighing only its opcode.
    ///
    /// Two questions are asked and both are answered by the opcode alone.
    /// [`select::banked`] refuses a step naming a register file this design
    /// synthesises none of, which is the difference between a design that
    /// cannot spell `FConst32` and one that spells it as an integer
    /// assignment and says nothing; [`select::reached`] refuses the transfers
    /// this design reaches through something it does not have. Whether the
    /// operands fit is [`Emitter::finish`]'s question, because that is where
    /// the arms are written.
    ///
    /// A call is the one step whose transfer is dropped. `target` here is an
    /// arm number of this record's own `case`, and what a call reaches is a
    /// whole other module.
    fn select(&self, step: Step, into: &mut [Self::Emit]) -> Result<usize> {
        select::banked(step.opcode)?;
        select::reached(step.opcode)?;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the arm the step at {} \
                 becomes",
                step.pc
            )
        };
        *slot = Selected {
            operation: u32::from(step.opcode.tag()),
            registers: ::polyasm_format::register::numbers(step.registers),
            immediate: step.immediate,
            auxiliary: step.auxiliary,
            target: if calls(step.opcode) {
                None
            } else {
                step.target
            },
            pc: step.pc,
        };
        Ok(1)
    }

    /// Writes the arms one selection becomes.
    ///
    /// One pass and no second walk, and here that is not a convenience but
    /// the shape of the target: an arm number is a step index, so the emit's
    /// own place in the selection is the state it is written as and a
    /// transfer naming step `n` is written as `pc <= n`. Every other machine
    /// in this tree has to measure what lies between a transfer and its
    /// landing; this one never asks.
    ///
    /// What comes out is a record's arms and not a whole module: the port
    /// list, the register array and the reset block belong to the record, and
    /// a selection is handed no record ordinal to name a module with. That is
    /// what [`Emitter::open`] and [`Emitter::close`] write on the other road.
    fn finish(&self, emits: &[Self::Emit], into: &mut [u8]) -> Result<usize> {
        let mut sink = Sink::new(into);
        for (index, emit) in emits.iter().enumerate() {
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
                emit,
            )?;
        }
        Ok(sink.written())
    }

    /// Opens one record for emission.
    ///
    /// A record becomes a module of its own, and the position of a directive
    /// within it becomes a state of that module's `case (pc)`. A transfer
    /// therefore names a position, which is what the backend counts for it.
    fn open(&mut self, record: u32) -> Result<()> {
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
            options,
            record,
            register_width::<REGISTERS>(),
            stack_top,
        )?;
        let written = sink.written();
        *emitted += written;
        self.opened = Some(record);
        self.opened_at = self.emitted - written;
        self.position = 0;
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        if self.opened.take().is_none() {
            bail!(InvalidInput, "no record is open for emission")
        }
        let Self {
            emitted, object, ..
        } = self;
        let Some(room) = object.get_mut(*emitted..) else {
            bail!(StorageFull, "the object buffer is too small")
        };
        let mut sink = Sink::new(room);
        emit::module_close(&mut sink)?;
        *emitted += sink.written();
        self.records += 1;
        Ok(self.emitted - self.opened_at)
    }

    /// Directs a constant into a register, refusing one wider than the word.
    ///
    /// The directive carries a hundred and twenty-eight bits because the
    /// registry has a constant that wide; the word this design synthesises is
    /// at most sixty-four, so a value past it is refused here rather than
    /// written with its top silently gone.
    /// Writes the assignment one constant is, and refuses one this design
    /// synthesises no file for.
    ///
    /// [`select::banked`] is asked here and not only on the selection road.
    /// The two roads reach the same `case` arm, and a directive stream naming
    /// `FConst32` carries the same register file a selected step does, so a
    /// road that did not ask would spell a float constant as an integer
    /// assignment and say nothing, which is exactly what asking on the other
    /// road exists to prevent.
    fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        select::banked(emit::named(operation)?)?;
        let Ok(held) = u64::try_from(value) else {
            bail!(
                Unsupported,
                "a word of this design holds at most sixty-four bits and \
                 {value} does not fit one"
            )
        };
        self.arm(|sink, options, position| {
            emit::constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                register,
                held,
            )
        })
    }

    /// Writes the assignment one move is, and refuses one this design
    /// synthesises no file for.
    ///
    /// Asked the same way [`Emitter::emit_const`] asks it and for the same
    /// reason: `Fmov` and `Vmov` are moves the registry names, and a road
    /// that read only the two register numbers would carry either through the
    /// integer file.
    #[inline]
    fn emit_move(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        select::banked(emit::named(operation)?)?;
        self.arm(|sink, options, position| {
            emit::moved(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                into,
                from,
            )
        })
    }

    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operation,
                into,
                left,
                right,
            )
        })
    }

    /// Writes the conditional move one choice is.
    ///
    /// A design has no flags register and no branch to spell a choice with:
    /// one arm assigns a ternary and the condition is an operand of it, so
    /// the case that made the default of this directive refuse — a machine
    /// holding guest registers in host ones with one linear cache — does not
    /// arise here.
    ///
    /// The banks are asked first, so a choice naming the floating or the
    /// vector file is refused for the file it names and not for the width the
    /// registry states about it.
    #[inline]
    fn emit_select(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        select::banked(emit::named(operation)?)?;
        self.arm(|sink, options, position| {
            emit::conditional_move(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operation,
                into,
                condition,
                when_true,
                when_false,
            )
        })
    }

    /// Writes the fused multiply-add one accumulating step is.
    ///
    /// The default refuses because a machine with no register of its own
    /// cannot hold the product while the addend is still needed. A design has
    /// no such trouble: the arm assigns once, out of the three registers it
    /// reads, and the register written is read in the same expression before
    /// anything is assigned to it.
    #[inline]
    fn emit_multiply_add(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        select::banked(emit::named(operation)?)?;
        self.arm(|sink, options, position| {
            emit::multiply_add(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operation,
                into,
                left,
                right,
                addend,
            )
        })
    }

    /// Folds a constant into the expression the arm assigns.
    ///
    /// A literal costs a design nothing (there is no immediate field to
    /// overflow and no register to stage it in), which is why
    /// [`Machine::capabilities`] answers that this design folds and why this is
    /// never declined.
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::binary_constant(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operation,
                into,
                left,
                immediate,
            )
        })
    }

    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::load(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operation,
                into,
                base,
                offset,
            )
        })
    }

    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::store(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operation,
                from,
                base,
                offset,
            )
        })
    }

    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::jump(sink, options, position, target)
        })
    }

    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::branch(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operation,
                left,
                right,
                immediate,
                target,
            )
        })
    }

    /// Answers a landing without writing an arm for it.
    ///
    /// A transfer here names the `case` arm it lands on, and an arm is
    /// written for every directed step and for nothing else, so the position
    /// a landing occupies is the ordinal the backend counts for it. What
    /// is left is to say so: a label that names anything but the step about
    /// to be written means the two counts drift apart, and that is
    /// refused here and never emitted as a design that transfers to the
    /// wrong arm.
    fn emit_label(&mut self, step: u32) -> Result<()> {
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

    /// Reads the stack pointer the module holds into a guest register.
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::frame_pointer(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                into,
            )
        })
    }

    /// Refuses a call of another record.
    ///
    /// Every record is a module of its own here, and a module has no return
    /// stack to come back through, so a design that answered this would be
    /// answering something it cannot run.
    #[inline]
    fn emit_call(&mut self, _record: u32, _arguments: &[u8]) -> Result<()> {
        bail!(Unsupported, "this design has no call stack")
    }

    #[inline]
    fn emit_call_indirect(&mut self, _register: u8) -> Result<()> {
        bail!(Unsupported, "this design has no call stack")
    }

    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        let id = u8::try_from(ordinal)
            .ok()
            .and_then(syscall::by_id)
            .ok_or_else(|| error!(Unsupported, "no host call {ordinal}"))?;
        let ordinal = u32::from(id.id().to_byte());
        self.arm(|sink, options, position| {
            emit::host_call(sink, options, position, ordinal)
        })
    }

    #[inline]
    fn emit_frame_open(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::frame(sink, options, position, bytes, true)
        })
    }

    #[inline]
    fn emit_frame_close(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::frame(sink, options, position, bytes, false)
        })
    }

    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::unary(
                sink,
                options,
                position,
                register_width::<REGISTERS>(),
                operation,
                into,
                from,
            )
        })
    }

    /// Refuses one bulk row of the instruction set, in this design's words.
    ///
    /// The trait's default refuses too, and this stands beside it because the
    /// two say different things. The default says a machine did not answer
    /// for the row; this says why, and the why is a fact about the design: one
    /// memory port, nothing behind it that walks a range, so a counted run is
    /// as many port transactions as it has words and every one of them is a
    /// load or a store the backend already directs.
    ///
    /// A design that grew a transfer engine spells the row here instead of
    /// refusing, and its refusal or its spelling is the whole answer: no flag
    /// stands beside it claiming the family on its behalf.
    #[inline]
    fn emit_memory(&mut self, operation: u32, _registers: &[u8]) -> Result<()> {
        bail!(
            Unsupported,
            "this design has no transfer engine, so opcode {operation} is the \
             loads and stores a backend directs itself"
        )
    }

    #[inline]
    fn emit_vector(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        bail!(Unsupported, "this design has no vector lane")
    }

    #[inline]
    fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
        _operand: u8,
    ) -> Result<()> {
        bail!(Unsupported, "this design has no atomic lane")
    }

    #[inline]
    fn emit_trap(&mut self, kind: u32, _pc: u32) -> Result<()> {
        self.arm(|sink, options, position| {
            emit::trap(sink, options, position, kind)
        })
    }

    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.arm(|sink, options, position| emit::ret(sink, options, position))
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
    fn upper_bound(&self, program: &P, record: u32) -> usize {
        program.steps(record).to_usize()
    }
}

/// Answers a cycle count in the width [`Capabilities`] carries.
///
/// The options count cycles in a `u64` so that a limit can be set past what a
/// timing field holds, and the capability's fields are `u32`. Saturating is
/// right here and a refusal is not: a design that costs more cycles than the
/// field names is still slower than every alternative, and the placement that
/// reads it only ever compares.
#[inline]
fn cycles_of(cycles: u64) -> u32 {
    u32::from_usize_or_max(cycles.to_usize_or_max())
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
fn register_number(position: usize) -> Result<u8> {
    u8::try_from(position).map_err(|_| {
        error!(InvalidInput, "a host call names a register past the file")
    })
}

/// Answers this design's register-file width as [`Capabilities`] carries it.
///
/// The width is a `const` parameter and so a `usize`, and the capability
/// field is a `u32`. Saturating is right for the same reason [`cycles_of`]
/// saturates: the field is only ever compared, and a design with more
/// registers than the field names still has at least that many.
#[inline]
fn register_width<const REGISTERS: usize>() -> u32 {
    u32::from_usize_or_max(REGISTERS)
}
