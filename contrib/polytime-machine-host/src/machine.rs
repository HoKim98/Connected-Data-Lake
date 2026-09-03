//! The [`Machine`] this host answers with.
//!
//! Nothing here allocates. The register file is a fixed array whose width is
//! the trait's own parameter, linear memory is a slice the caller lends, and a
//! host call writes its answer into a caller's slice and answers a length. What
//! a heap would have carried (the guest stack) is a pointer into the top of
//! that same lent memory, so a machine with no allocator at all runs every
//! record this one runs.

use ::polyasm_format::{
    executable::{
        Instruction, Instructions, Opcode, OperandLayout, PACKED_REGISTER_BITS,
        PACKED_REGISTER_MASK, instructions,
    },
    ir::Program,
    syscall::{self, Id},
};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Ground, Instructions as Available},
    environment::Environment,
    machine::{Emitter, Machine},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{BigPrimitive, Primitive, ShortPrimitive, SignedPrimitive},
};

pub use crate::consts::{BODY_WORDS, HOST_CALL_WIDTH};
use crate::{
    consts::{FALSE, NARROW_ACCESS_BYTES, RETURNED, STEP_REGISTERS, TRUE},
    options::HostMachineOptions,
    step::{Step, StepKind},
};

/// Where one record's instructions live and how far its program counter runs.
///
/// A body is three numbers (the byte the record's frames start at, how many
/// bytes they take, and the virtual size its program counters advance over), so
/// a machine is handed a table of them without either side naming a type the
/// other owns.
pub type Body = [u32; BODY_WORDS];

/// What one executed instruction decided about what runs next.
enum Flow {
    /// The record answered, and the value it answered with.
    Halt(u32),
    /// The program counter the machine continues at.
    Next(u32),
}

/// The operands one instruction carries, read into the shape every opcode
/// this machine executes is served by.
#[derive(Copy, Clone, Debug, Default)]
struct Fields {
    /// The unsigned immediate an opcode carries beside its registers.
    aux: u32,
    /// The signed immediate an opcode carries beside its registers.
    immediate: i64,
    /// The registers the opcode named, in the order its layout names them.
    regs: [u8; STEP_REGISTERS],
    /// The program counter a control transfer resolved to.
    target: u32,
}

/// A fail-closed reader over one instruction's operand bytes.
struct Operands<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Operands<'a> {
    /// Starts a reader at the head of one instruction's operand bytes. `const`
    /// so that a reader costs nothing beyond the two words it is.
    #[inline]
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// Takes the next `len` bytes, or fails.
    ///
    /// Both the addition and the slice are checked, and each has its own
    /// message: an overflow means the operand list claims a length no
    /// buffer could hold, while a short slice means this instruction is
    /// truncated. Distinguishing them is what tells a reader whether the
    /// bytecode is malformed or merely cut off.
    ///
    /// Every reader below goes through here, so there is exactly one place a
    /// malformed operand list can slip past.
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| error!(InvalidData, "operand list overflowed"))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| error!(InvalidData, "operand list ended early"))?;
        self.position = end;
        Ok(bytes)
    }

    /// One byte, the narrowest read the operand encoding uses.
    #[inline]
    fn byte(&mut self) -> Result<u8> {
        let byte = self.take(1)?.first().copied();
        byte.ok_or_else(|| error!(InvalidData, "operand list ended early"))
    }

    /// A register name, which is one byte.
    ///
    /// Named separately from [`Self::byte`] even though it does the same thing,
    /// because the caller's intent is what makes an operand list readable, and
    /// if register names ever widen, only this changes.
    #[inline]
    fn register(&mut self) -> Result<u8> {
        self.byte()
    }

    /// Two bytes, little-endian.
    ///
    /// The byte order is the format's and not the host's: a `.poly` image reads
    /// the same on a big-endian host, which is why `from_le_bytes` is spelled
    /// rather than `from_ne_bytes`.
    #[inline]
    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(size_of::<u16>())?;
        Ok(u16::from_le_bytes(bytes.try_into().map_err(|_| {
            error!(InvalidData, "operand is not two bytes wide")
        })?))
    }

    /// Four bytes, little-endian and signed, which is how every branch
    /// displacement and short immediate is encoded.
    #[inline]
    fn i32(&mut self) -> Result<i32> {
        let bytes = self.take(size_of::<i32>())?;
        Ok(i32::from_le_bytes(bytes.try_into().map_err(|_| {
            error!(InvalidData, "operand is not four bytes wide")
        })?))
    }

    /// Eight bytes, little-endian and signed, for the wide immediate forms.
    #[inline]
    fn i64(&mut self) -> Result<i64> {
        let bytes = self.take(size_of::<i64>())?;
        Ok(i64::from_le_bytes(bytes.try_into().map_err(|_| {
            error!(InvalidData, "operand is not eight bytes wide")
        })?))
    }

    /// Four bytes reinterpreted as unsigned.
    ///
    /// Reads through [`Self::i32`] rather than duplicating the decode, since
    /// the bytes are identical and only the caller's reading of them
    /// differs.
    #[inline]
    fn u32(&mut self) -> Result<u32> {
        Ok(self.i32()?.to_unsigned())
    }
}

/// Reads the operands of one framed instruction.
///
/// The layout is the one the opcode registry names, so nothing here decides
/// what an operand list looks like; it only reads the shape the format
/// publishes for that opcode.
fn fields(frame: Instruction<'_>, pc: u32) -> Result<Fields> {
    let mut operands = Operands::new(frame.operands());
    let mut fields = Fields::default();
    let target = |operands: &mut Operands<'_>| -> Result<u32> {
        let offset = i64::from(operands.i32()?);
        u32::try_from(i64::from(pc) + offset).map_err(|_| {
            error!(InvalidData, "a transfer left the record it is in")
        })
    };
    match frame.opcode().operand_layout() {
        OperandLayout::None => {}
        OperandLayout::Register => fields.regs[0] = operands.register()?,
        OperandLayout::TwoRegisters => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
        }
        OperandLayout::RegisterI32 => {
            fields.regs[0] = operands.register()?;
            fields.immediate = i64::from(operands.i32()?);
        }
        OperandLayout::RegisterI64 => {
            fields.regs[0] = operands.register()?;
            fields.immediate = operands.i64()?;
        }
        OperandLayout::TwoRegistersU32 => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.aux = operands.u32()?;
        }
        OperandLayout::PackedRegisters => {
            let bits = operands.u16()?;
            for (index, slot) in fields.regs.iter_mut().enumerate() {
                let named = u32::try_from_usize(index)
                    .and_then(|place| {
                        place.checked_mul(u32::from(PACKED_REGISTER_BITS))
                    })
                    .and_then(|shift| bits.checked_shr(shift))
                    .map(|bits| bits & PACKED_REGISTER_MASK)
                    .and_then(Primitive::try_to_u8);
                let Some(named) = named else {
                    bail!(
                        InvalidData,
                        "a packed operand names no such register"
                    )
                };
                *slot = named;
            }
        }
        OperandLayout::Target => fields.target = target(&mut operands)?,
        OperandLayout::RegisterTarget => {
            fields.regs[0] = operands.register()?;
            fields.target = target(&mut operands)?;
        }
        OperandLayout::TwoRegistersTarget => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.target = target(&mut operands)?;
        }
        OperandLayout::AddressOffset => match frame.opcode() {
            Opcode::XLoad8U32O32 | Opcode::XLoad64LeO32 => {
                fields.regs[0] = operands.register()?;
                fields.regs[1] = operands.register()?;
                fields.immediate = i64::from(operands.i32()?);
            }
            Opcode::XStore8O32 | Opcode::XStore64LeO32 => {
                fields.regs[1] = operands.register()?;
                fields.immediate = i64::from(operands.i32()?);
                fields.regs[0] = operands.register()?;
            }
            opcode => {
                bail!(Unsupported, "this machine has no {opcode:?}")
            }
        },
        OperandLayout::U32 => fields.aux = operands.u32()?,
        OperandLayout::Byte => fields.aux = u32::from(operands.byte()?),
        layout => bail!(Unsupported, "this machine has no {layout:?} operand"),
    }
    Ok(fields)
}

/// Reads the framed instructions of one body.
fn frames(body: &[u8], code_size: u32) -> Result<Instructions<'_>> {
    instructions(body, code_size)
        .map_err(|error| error!(InvalidData, "{error}"))
}

/// Answers the instruction stream positioned at one program counter.
fn seek(body: &[u8], code_size: u32, target: u32) -> Result<Instructions<'_>> {
    let mut cursor = frames(body, code_size)?;
    let mut pc: u32 = 0;
    while pc < target {
        let frame = cursor.next().ok_or_else(|| {
            error!(
                InvalidData,
                "a transfer named a program counter past the record"
            )
        })?;
        pc = pc.checked_add(u32::from(frame.advance())).ok_or_else(|| {
            error!(InvalidData, "a record outran its program counter")
        })?;
    }
    if pc != target {
        bail!(InvalidData, "a transfer landed between two instructions")
    }
    Ok(cursor)
}

/// The machine this host itself is.
///
/// `REGISTERS` is the width of the file it carries. Linear memory is lent by
/// the caller and never grown, and the guest stack descends from its top by
/// no more than the options allow.
///
/// Entering a record resets the file to zero and the stack pointer to the
/// top of memory, so what a record answers is decided by the record and the
/// memory it is lent, never by the record entered before it.
pub struct HostMachine<'a, const REGISTERS: usize> {
    bodies: &'a [Body],
    code: &'a [u8],
    emitted: usize,
    linear: &'a mut [u8],
    object: &'a mut [u8],
    opened: Option<u32>,
    opened_at: usize,
    options: HostMachineOptions,
    registers: [u64; REGISTERS],
    retired: u64,
    stack: u64,
}

impl<'a, const REGISTERS: usize> HostMachine<'a, REGISTERS> {
    /// Lends this machine one program and the memory it addresses.
    pub fn new(
        code: &'a [u8],
        bodies: &'a [Body],
        linear: &'a mut [u8],
        object: &'a mut [u8],
        options: HostMachineOptions,
    ) -> Result<Self> {
        for body in bodies {
            let [first, length, _code_size] = *body;
            let end = first
                .to_usize()
                .checked_add(length.to_usize())
                .ok_or_else(|| error!(InvalidInput, "a body overflowed"))?;
            if end > code.len() {
                bail!(InvalidInput, "a body ran past the program")
            }
        }
        let stack = u64::from_usize(linear.len());
        Ok(Self {
            bodies,
            code,
            emitted: 0,
            linear,
            object,
            opened: None,
            opened_at: 0,
            options,
            registers: [0; REGISTERS],
            retired: 0,
            stack,
        })
    }

    /// Answers the step table emitted to this point.
    #[inline]
    pub fn emitted(&self) -> &[u8] {
        self.object.get(..self.emitted).unwrap_or_default()
    }

    /// Appends one step of the record being emitted.
    fn step(&mut self, step: Step) -> Result<()> {
        if self.opened.is_none() {
            bail!(InvalidInput, "no record is open for emission")
        }
        let room = self.object.get_mut(self.emitted..).ok_or_else(|| {
            error!(StorageFull, "the step table holds no further step")
        })?;
        let written = step.write(room)?;
        self.emitted = self.emitted.checked_add(written).ok_or_else(|| {
            error!(StorageFull, "the step table wrapped its own length")
        })?;
        Ok(())
    }

    /// Answers how many instructions the machine has retired.
    ///
    /// The count survives the step ceiling that stood beside it. Nothing
    /// enforced that ceiling, so it and its per-instruction test are gone,
    /// while this counter answers to
    /// `polytime-machine-verilog`'s equivalence tests, which prove the design
    /// and this machine retire the same steps for the same body. One
    /// increment is what that proof costs.
    #[inline]
    pub const fn retired(&self) -> u64 {
        self.retired
    }

    /// Answers where the guest stack pointer stands.
    #[inline]
    pub const fn stack(&self) -> u64 {
        self.stack
    }

    /// Answers the lowest address the guest stack may descend to.
    #[inline]
    fn floor(&self) -> u64 {
        let length = u64::from_usize(self.linear.len());
        length - self.options.stack_bytes.min(length)
    }

    /// Finds one record's frames and the virtual size its program counters run
    /// over.
    ///
    /// The two are returned together because neither is usable alone: the byte
    /// slice says what to execute and the code size says what a branch target
    /// may legally be. A record ordinal outside the table is `NotFound`
    /// and never a panic, so a malformed image is refused and the process
    /// keeps running.
    fn body(&self, record: u32) -> Result<(&'a [u8], u32)> {
        let body = usize::try_from(record)
            .ok()
            .and_then(|record| self.bodies.get(record))
            .ok_or_else(|| error!(NotFound, "no record {record}"))?;
        let [first, length, code_size] = *body;
        let start = usize::try_from(first)
            .map_err(|_| error!(NotFound, "no record {record}"))?;
        let end = usize::try_from(length)
            .ok()
            .and_then(|length| start.checked_add(length))
            .ok_or_else(|| error!(NotFound, "no record {record}"))?;
        let code = self
            .code
            .get(start..end)
            .ok_or_else(|| error!(NotFound, "no record {record}"))?;
        Ok((code, code_size))
    }

    /// Reads one guest register, or fails if the image named one this machine
    /// does not have.
    ///
    /// Checked rather than indexed because the register name comes out of the
    /// image: `REGISTERS` is this machine's width and nothing in the bytecode
    /// is obliged to respect it.
    #[inline]
    fn register(&self, index: u8) -> Result<u64> {
        self.registers
            .get(usize::from(index))
            .copied()
            .ok_or_else(|| error!(InvalidInput, "no register x{index}"))
    }

    /// Writes one guest register, refusing a name outside the file for the same
    /// reason the read does.
    fn set_register(&mut self, index: u8, value: u64) -> Result<()> {
        *self
            .registers
            .get_mut(usize::from(index))
            .ok_or_else(|| error!(InvalidInput, "no register x{index}"))? =
            value;
        Ok(())
    }

    /// Folds a base register and a signed displacement into a host index.
    ///
    /// The arithmetic runs in `i64` because the displacement is signed, and
    /// each step is checked: a base that does not fit `i64`, an addition
    /// that overflows, and a result that is negative all mean the guest
    /// named an address it does not have. Doing this in `usize` would turn
    /// a negative displacement into a very large index that then passes a
    /// naive bounds check on some hosts.
    fn address(&self, fields: Fields) -> Result<usize> {
        let base = self.register(fields.regs[1])?;
        let address = i64::try_from(base)
            .ok()
            .and_then(|base| base.checked_add(fields.immediate))
            .and_then(|address| usize::try_from(address).ok())
            .ok_or_else(|| {
                error!(InvalidInput, "the guest named an address it has not")
            })?;
        Ok(address)
    }

    /// A read-only window of `width` bytes at the computed address.
    ///
    /// `saturating_add` on the end rather than `checked_add`: saturating to
    /// `usize::MAX` produces a range that no slice contains, so the bounds
    /// check below refuses it anyway and there is one failure path rather
    /// than two.
    fn cell(&self, fields: Fields, width: usize) -> Result<&[u8]> {
        let address = self.address(fields)?;
        self.linear
            .get(address..address.saturating_add(width))
            .ok_or_else(|| {
                error!(InvalidInput, "the guest addressed past its memory")
            })
    }

    /// The same window under an exclusive borrow, for stores.
    fn cell_mut(&mut self, fields: Fields, width: usize) -> Result<&mut [u8]> {
        let address = self.address(fields)?;
        self.linear
            .get_mut(address..address.saturating_add(width))
            .ok_or_else(|| {
                error!(InvalidInput, "the guest addressed past its memory")
            })
    }

    /// Marshals a guest syscall into the machine's host-call boundary and puts
    /// the answers back.
    ///
    /// Argument and answer counts come from the syscall descriptor rather than
    /// from the instruction, so an image that names a syscall cannot also
    /// decide how many registers it reads. Arguments are taken from `x0`
    /// upward and answers written back the same way, which is the calling
    /// convention the descriptor table fixes.
    ///
    /// The arrays are fixed at `HOST_CALL_WIDTH` so this allocates nothing,
    /// which is the whole crate's constraint.
    fn host_call(&mut self, fields: Fields, next: u32) -> Result<Flow> {
        let id = u8::try_from(fields.aux)
            .map_err(|_| error!(Unsupported, "no host call {}", fields.aux))?;
        let descriptor = syscall::by_id(id)
            .ok_or_else(|| error!(Unsupported, "no host call {id}"))?;
        let mut arguments = [0; HOST_CALL_WIDTH];
        let taken = descriptor.params().len();
        for index in 0..taken {
            let name = u8::try_from_usize(index).ok_or_else(|| {
                error!(Unsupported, "a host call takes more than a register")
            })?;
            let value = self.register(name)?;
            let slot = arguments.get_mut(index).ok_or_else(|| {
                error!(Unsupported, "a host call takes more than this holds")
            })?;
            *slot = value;
        }
        let mut answers = [0; HOST_CALL_WIDTH];
        let given = descriptor.returns().len();
        let (Some(given_arguments), Some(room)) =
            (arguments.get(..taken), answers.get_mut(..given))
        else {
            bail!(Unsupported, "a host call is wider than this machine holds")
        };
        let answered =
            Environment::call(self, u32::from(id), given_arguments, room)?;
        for index in 0..answered {
            let name = u8::try_from_usize(index).ok_or_else(|| {
                error!(Unsupported, "a host call answers more than a register")
            })?;
            let value = answers.get(index).copied().ok_or_else(|| {
                error!(Unsupported, "a host call answered past what it holds")
            })?;
            self.set_register(name, value)?;
        }
        Ok(Flow::Next(next))
    }

    /// Performs one instruction and answers what runs next.
    ///
    /// Returning a [`Flow`] rather than mutating a program counter field is
    /// what keeps the fetch loop in [`Machine::enter`] able to tell a
    /// fall-through from a taken branch: a fall-through can reuse the
    /// cursor it holds, while a transfer has to seek. Collapsing the
    /// two would make every instruction pay for the seek.
    fn execute(
        &mut self,
        frame: Instruction<'_>,
        pc: u32,
        next: u32,
    ) -> Result<Flow> {
        let fields = fields(frame, pc)?;
        let [first, second, third] = fields.regs;
        match frame.opcode() {
            Opcode::Nop => Ok(Flow::Next(next)),
            Opcode::Ret => match self.register(RETURNED)?.try_to_u32() {
                Some(answer) => Ok(Flow::Halt(answer)),
                None => {
                    bail!(InvalidData, "a record answered wider than a status")
                }
            },
            Opcode::Trap => bail!(Interrupted, "the record trapped"),
            Opcode::Xzero => {
                self.set_register(first, FALSE)?;
                Ok(Flow::Next(next))
            }
            Opcode::Xone => {
                self.set_register(first, TRUE)?;
                Ok(Flow::Next(next))
            }
            Opcode::Xmov => {
                let value = self.register(second)?;
                self.set_register(first, value)?;
                Ok(Flow::Next(next))
            }
            Opcode::Xconst32 | Opcode::Xconst64 => {
                self.set_register(first, fields.immediate.to_unsigned())?;
                Ok(Flow::Next(next))
            }
            Opcode::Xadd64U32 => {
                let value =
                    self.register(second)?.wrapping_add(u64::from(fields.aux));
                self.set_register(first, value)?;
                Ok(Flow::Next(next))
            }
            Opcode::Xsub64U32 => {
                let value =
                    self.register(second)?.wrapping_sub(u64::from(fields.aux));
                self.set_register(first, value)?;
                Ok(Flow::Next(next))
            }
            Opcode::Xadd64 => {
                let value =
                    self.register(second)?.wrapping_add(self.register(third)?);
                self.set_register(first, value)?;
                Ok(Flow::Next(next))
            }
            Opcode::Xult64 => {
                let value =
                    u64::from(self.register(second)? < self.register(third)?);
                self.set_register(first, value)?;
                Ok(Flow::Next(next))
            }
            Opcode::Jump => Ok(Flow::Next(fields.target)),
            Opcode::BrIf => {
                let taken = self.register(first)? != FALSE;
                Ok(Flow::Next(if taken { fields.target } else { next }))
            }
            Opcode::BrIfNot => {
                let taken = self.register(first)? == FALSE;
                Ok(Flow::Next(if taken { fields.target } else { next }))
            }
            Opcode::BrIfXult64 => {
                let taken = self.register(first)? < self.register(second)?;
                Ok(Flow::Next(if taken { fields.target } else { next }))
            }
            Opcode::BrIfXeq64 => {
                let taken = self.register(first)? == self.register(second)?;
                Ok(Flow::Next(if taken { fields.target } else { next }))
            }
            Opcode::XLoad64LeO32 => {
                let cell = self.cell(fields, size_of::<u64>())?;
                let value =
                    u64::from_le_bytes(cell.try_into().map_err(|_| {
                        error!(InvalidData, "a load read a partial cell")
                    })?);
                self.set_register(first, value)?;
                Ok(Flow::Next(next))
            }
            Opcode::XLoad8U32O32 => {
                let cell = self.cell(fields, NARROW_ACCESS_BYTES)?;
                let byte = cell.first().copied().ok_or_else(|| {
                    error!(InvalidData, "a load read a partial cell")
                })?;
                let value = u64::from(byte);
                self.set_register(first, value)?;
                Ok(Flow::Next(next))
            }
            Opcode::XStore64LeO32 => {
                let value = self.register(first)?;
                let cell = self.cell_mut(fields, size_of::<u64>())?;
                cell.copy_from_slice(&value.to_le_bytes());
                Ok(Flow::Next(next))
            }
            Opcode::XStore8O32 => {
                let [value, ..] = self.register(first)?.to_le_bytes();
                let cell = self.cell_mut(fields, NARROW_ACCESS_BYTES)?;
                let slot = cell.first_mut().ok_or_else(|| {
                    error!(InvalidData, "a store reached a partial cell")
                })?;
                *slot = value;
                Ok(Flow::Next(next))
            }
            Opcode::StackAlloc32 => {
                let floor = self.floor();
                self.stack = self
                    .stack
                    .checked_sub(u64::from(fields.aux))
                    .filter(|stack| *stack >= floor)
                    .ok_or_else(|| {
                        error!(OutOfMemory, "the guest stack ran out")
                    })?;
                Ok(Flow::Next(next))
            }
            Opcode::StackFree32 => {
                let ceiling = u64::from_usize(self.linear.len());
                self.stack = self
                    .stack
                    .checked_add(u64::from(fields.aux))
                    .filter(|stack| *stack <= ceiling)
                    .ok_or_else(|| {
                        error!(InvalidInput, "the guest freed what it had not")
                    })?;
                Ok(Flow::Next(next))
            }
            Opcode::XmovFp => {
                let stack = self.stack;
                self.set_register(first, stack)?;
                Ok(Flow::Next(next))
            }
            Opcode::CallIndirectHost => self.host_call(fields, next),
            opcode => bail!(Unsupported, "this machine has no {opcode:?}"),
        }
    }
}

impl<const REGISTERS: usize> Environment for HostMachine<'_, REGISTERS> {
    /// Answers what this machine can be asked for.
    ///
    /// This host runs a record by interpreting PolyASM rather than by
    /// lowering it to what this processor speaks, so what it answers is
    /// PolyASM's own shape corrected to what this interpreter actually has:
    /// no vector lane, no atomic lane and no bulk engine, because a step
    /// table with no such step in it is what a record becomes here. Naming
    /// the host's would promise a backend instructions this machine never
    /// reaches.
    ///
    /// Its memory is a slice the caller lent and cannot be grown a page at a
    /// time, which is the same thing PolyASM says of itself: it
    /// carries its heap and never pages.
    ///
    /// It counts instructions rather than cycles, so it states no timing at
    /// all: a backend reads `None` as "do not schedule for it", and never as
    /// a claim that a step here is free.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            ground: Ground::Hosted,
            held_registers: u32::from_usize_or_max(REGISTERS),
            inline_copy_bytes: 0,
            instructions: Available::default(),
            timing: None,
            ..Capabilities::POLYASM64
        }
    }

    /// The memory the caller lent, handed back unchanged.
    ///
    /// This machine owns no memory of its own; the guest stack lives at the top
    /// of this same slice, which is why nothing here allocates.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    /// The register file as a fixed array, so its width is the trait's
    /// parameter and not a runtime length a caller could get wrong.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Runs one record to its return.
    ///
    /// Registers, the retired count and the stack pointer are all reset at
    /// entry: a record must not observe what a previous one left behind,
    /// and the stack starts at the top of the lent memory because it
    /// descends.
    ///
    /// The step limit is checked before each instruction, so
    /// a record that exceeds it stops without having run the step that
    /// would have. The cursor is only re-seeked when the flow's target
    /// differs from the natural next counter, which is what keeps
    /// straight-line execution at one fetch per instruction.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "host_enter",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn enter(&mut self, record: u32) -> Result<u32> {
        #[cfg(feature = "tracing")]
        ::tracing::debug!(record, "entering a record");

        let (body, code_size) = self.body(record)?;
        self.registers = [0; REGISTERS];
        self.retired = 0;
        self.stack = u64::from_usize(self.linear.len());
        let mut cursor = frames(body, code_size)?;
        let mut pc: u32 = 0;
        loop {
            let frame = cursor.next().ok_or_else(|| {
                error!(InvalidData, "record {record} ran off its own end")
            })?;
            let next = pc.checked_add(u32::from(frame.advance())).ok_or_else(
                || error!(InvalidData, "record {record} outran its counter"),
            )?;
            self.retired += 1;
            match self.execute(frame, pc, next)? {
                Flow::Halt(status) => return Ok(status),
                Flow::Next(target) => {
                    if target != next {
                        cursor = seek(body, code_size, target)?;
                    }
                    pc = target;
                }
            }
        }
    }

    /// Serves the handful of host calls this machine answers itself.
    ///
    /// Argument and answer counts are checked against the descriptor before
    /// anything is done, so a mismatched call is refused rather than reading
    /// whatever is in the caller's slice. Unknown identifiers are
    /// `Unsupported` rather than ignored, because a guest whose syscall
    /// silently did nothing would continue on a false answer.
    ///
    /// `RuntimeWake` and `RuntimeCurrentWake` answer nothing at all and
    /// `TimeSleepRaw` answers zero: this machine runs one record to completion
    /// with nothing beside it, so there is no one to wake and no time to
    /// wait for.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "host_call",
        level = tracing::Level::INFO,
        skip(self, arguments, answers),
        err(Display),
    ))]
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
                let slot = answers.first_mut().ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "{} answers one value",
                        descriptor.name()
                    )
                })?;
                *slot = u64::from(self.options.identity);
                Ok(1)
            }
            Id::RuntimeCurrentWake | Id::RuntimeWake => Ok(0),
            Id::TimeSleepRaw => {
                let slot = answers.first_mut().ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "{} answers one value",
                        descriptor.name()
                    )
                })?;
                *slot = 0;
                Ok(1)
            }
            Id::RuntimeAbort => {
                bail!(Interrupted, "the guest asked this machine to stop")
            }
            id => bail!(Unsupported, "this machine serves no {id:?}"),
        }
    }
}

impl<const REGISTERS: usize> Emitter for HostMachine<'_, REGISTERS> {
    /// Nothing, because this machine has not been given a selection yet.
    ///
    /// The unit type is the truthful answer while [`Machine::select`] and
    /// [`Machine::finish`] are the refusing defaults: naming a real
    /// instruction here would say bytes come out of that pair, and none do.
    /// It becomes this target's own instruction when the lowering below moves
    /// into a selection.
    type Emit = ();

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    /// Opens one record for emission.
    ///
    /// This host interprets PolyASM, so a record becomes the flat step table
    /// an interpreting machine fetches from, one [`Step`] per directive,
    /// written into the buffer the machine is lent. A step this machine has
    /// no lane for is refused rather than written, so a backend learns what
    /// this machine cannot do by being told rather than by emitting
    /// something that will not run.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "host_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.opened.is_some() {
            bail!(InvalidInput, "a record stands open for emission")
        }
        self.body(record)?;
        self.opened = Some(record);
        self.opened_at = self.emitted;
        Ok(())
    }

    /// Closes the open record and answers how many bytes are written since it
    /// is opened.
    ///
    /// The length is the difference between two marks, with no running
    /// count, so a record that emitted nothing answers zero without a
    /// separate case. Closing with nothing open is refused, since it would
    /// report a length for a record that is never opened.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "host_close",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    #[inline]
    fn close(&mut self) -> Result<usize> {
        if self.opened.take().is_none() {
            bail!(InvalidInput, "no record is open for emission")
        }
        Ok(self.emitted - self.opened_at)
    }

    /// Writes the constant into the step's wide immediate field, which is the
    /// one place a full `u64` fits in a table entry.
    #[inline]
    fn emit_const(
        &mut self,
        _operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        let value = u64::try_from(value).map_err(|_| {
            error!(Unsupported, "this machine holds no constant that wide")
        })?;
        self.step(Step::new(StepKind::Const, register, 0, 0, 0, value))
    }

    /// Writes a register-to-register move as a step of its own rather than
    /// folding it into the next one, because the interpreter fetches whole
    /// steps and has nowhere to hide a move.
    #[inline]
    fn emit_move(&mut self, _operation: u32, into: u8, from: u8) -> Result<()> {
        self.step(Step::new(StepKind::Move, into, from, 0, 0, 0))
    }

    /// Writes the arithmetic step with its opcode tag validated.
    ///
    /// The tag goes through [`opcode`] rather than being stored raw, so a
    /// directive carrying a tag no opcode claims is refused at emission
    /// instead of reaching the interpreter's dispatch, where the only
    /// honest answer would be to trap.
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let operation = opcode(operation)?;
        self.step(Step::new(StepKind::Binary, into, left, right, operation, 0))
    }

    /// Folds the immediate, because one table entry carries one.
    ///
    /// A step of this table has a field for a constant that a plain
    /// arithmetic step leaves empty, so folding costs this machine nothing
    /// and saves the backend from finding a register to put the constant in.
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        self.step(Step::new(
            StepKind::BinaryConstant,
            into,
            left,
            0,
            operation,
            immediate.to_unsigned(),
        ))
    }

    /// Writes a load down with the tag it came from.
    ///
    /// The tag carries the width, the signedness and the addressing family
    /// together, so this machine reads all three through `polyasm-format`
    /// rather than through a table of its own.
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.step(Step::new(
            StepKind::Load,
            into,
            base,
            0,
            operation,
            offset.to_unsigned(),
        ))
    }

    /// Writes a store down with the tag it came from.
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.step(Step::new(
            StepKind::Store,
            0,
            from,
            base,
            operation,
            offset.to_unsigned(),
        ))
    }

    /// Writes the step ordinal into the immediate field. The target is a
    /// directed step ordinal and not a program counter, so it stays valid
    /// when the backend deletes steps.
    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.step(Step::new(StepKind::Jump, 0, 0, 0, 0, u64::from(target)))
    }

    /// Writes a branch down with the comparison it came from.
    ///
    /// One table entry carries one immediate, and a branch that compares
    /// against a constant needs two: the constant and the target. Rather
    /// than drop the constant and emit a body that branches on the wrong
    /// thing, this refuses, and the entry needs a second immediate before
    /// the immediate-carrying branch forms can be written here.
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        if immediate != 0 {
            bail!(
                Unsupported,
                "one table entry carries one immediate, and a branch \
                 comparing against a constant needs two"
            )
        }
        self.step(Step::new(
            StepKind::Branch,
            0,
            left,
            right,
            operation,
            u64::from(target),
        ))
    }

    /// Takes a landing and writes nothing down for it.
    ///
    /// A landing tells a machine that holds guest registers in host ones where
    /// it has to write them back. This machine holds none between steps (it
    /// fetches the file on every step it runs), so a landing costs it nothing
    /// and needs no entry.
    #[inline]
    fn emit_label(&mut self, _step: u32) -> Result<()> {
        Ok(())
    }

    /// Writes the frame pointer down as a step of its own.
    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.step(Step::new(StepKind::FramePointer, into, 0, 0, 0, 0))
    }

    /// Resolves the record before writing the step down.
    ///
    /// Calling [`Self::body`] here turns a call to a record that does not exist
    /// into an emission failure, where the backend still knows which directive
    /// it is, rather than into a `NotFound` in the middle of a later run.
    #[inline]
    fn emit_call(&mut self, record: u32, _arguments: &[u8]) -> Result<()> {
        self.body(record)?;
        self.step(Step::new(StepKind::Call, 0, 0, 0, 0, u64::from(record)))
    }

    /// Writes the register down without resolving anything, since the record is
    /// whatever that register holds when the step runs.
    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        self.step(Step::new(StepKind::CallIndirect, 0, register, 0, 0, 0))
    }

    /// Resolves the ordinal through the syscall table before writing the step.
    ///
    /// An ordinal no descriptor claims is refused at emission, so the
    /// interpreter never has to handle a step naming a host call that does
    /// not exist.
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        let id = u8::try_from(ordinal)
            .ok()
            .and_then(syscall::by_id)
            .ok_or_else(|| error!(Unsupported, "no host call {ordinal}"))?;
        self.step(Step::new(
            StepKind::HostCall,
            0,
            0,
            0,
            u32::from(id.id().to_byte()),
            0,
        ))
    }

    /// Writes the byte count into the wide immediate. The frame is opened by
    /// the step at run time, well after emission, because the stack
    /// pointer is guest state and emission touches none.
    fn emit_frame_open(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        self.step(Step::new(StepKind::FrameOpen, 0, 0, 0, 0, u64::from(bytes)))
    }

    /// The mirror of the open, carrying the same byte count so the two can be
    /// checked against each other at run time.
    fn emit_frame_close(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        self.step(Step::new(
            StepKind::FrameClose,
            0,
            0,
            0,
            0,
            u64::from(bytes),
        ))
    }

    /// Writes the unary step with its opcode tag validated.
    ///
    /// The tag goes through [`opcode`] rather than being stored raw, so a
    /// directive carrying a tag no opcode claims is refused here instead of
    /// reaching the interpreter's dispatch.
    #[inline]
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        let operation = opcode(operation)?;
        self.step(Step::new(StepKind::Unary, into, from, 0, operation, 0))
    }

    /// Writes the bulk helper down with its three registers.
    ///
    /// The count is a register, which is why this form
    /// is always available while the constant form is declined.
    fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        self.step(Step::new(
            StepKind::Memory,
            destination,
            source,
            count,
            helper,
            0,
        ))
    }

    /// Declines the constant form.
    ///
    /// This machine fetches one step at a time and has nothing to gain from
    /// knowing a length ahead of the general step, so it passes and lets
    /// [`Emitter::emit_memory`] stand.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _bytes: u64,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Refuses, because the step table has no vector entry.
    ///
    /// Refusing rather than expanding into scalar steps is deliberate: a
    /// backend that is told no can choose a different lowering, while a
    /// silent expansion would give it a body whose cost bears no relation
    /// to what it asked for.
    #[inline]
    fn emit_vector(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        bail!(Unsupported, "this machine's step table has no vector lane")
    }

    /// Refuses, for the same reason the vector lane does. This machine runs one
    /// record at a time with nothing beside it, so an atomic has nothing to be
    /// atomic against, but a backend that needs one still has to be told rather
    /// than handed a plain access.
    #[inline]
    fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
        _operand: u8,
    ) -> Result<()> {
        bail!(Unsupported, "this machine's step table has no atomic lane")
    }

    /// Writes the guard's refusal down as a step, carrying the kind and the
    /// program counter so the failure at run time names the site the guard
    /// decided on and not the step that happened to run.
    #[inline]
    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        self.step(Step::new(StepKind::Trap, 0, 0, 0, kind, u64::from(pc)))
    }

    /// Writes the return step. It carries no operands: the record's answer
    /// stands in `x0`, which is where the interpreter reads it.
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.step(Step::new(StepKind::Return, 0, 0, 0, 0, 0))
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized, const REGISTERS: usize> Machine<P>
    for HostMachine<'_, REGISTERS>
{
    /// No emits, which is what a machine that selects nothing produces.
    ///
    /// A caller sizing a buffer from this lends nothing, which is exactly
    /// right until [`Machine::select`] answers instructions rather than
    /// refusing.
    #[inline]
    fn upper_bound(&self, _program: &P, _record: u32) -> usize {
        0
    }
}

/// Reads one directive's opcode through the format that published it.
fn opcode(operation: u32) -> Result<u32> {
    u16::try_from(operation)
        .ok()
        .and_then(Opcode::from_tag)
        .map(|opcode| u32::from(opcode.tag()))
        .ok_or_else(|| error!(Unsupported, "no opcode is tagged {operation}"))
}
