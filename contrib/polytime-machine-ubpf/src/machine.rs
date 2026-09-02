//! The machine userspace BPF is.
//!
//! It is one instruction set and two machines. Everything this machine emits
//! is emitted by [`::polytime_machine_ebpf::BpfMachine`], word for word,
//! because the words are the same words: what makes this a different machine
//! is that nothing above it proves anything about them first, and that the
//! program runs here, in this process, rather than being handed to a loader.
//!
//! So the emission half of [`Machine`] is delegation and nothing else, and
//! the two places this machine is not the kernel's are exactly the two places
//! a placement decision has to read: [`Machine::capabilities`], and the
//! [`crate::options::UbpfMachineOptions`] the shared emitter is handed.
//!
//! Nothing here allocates. The register file is a fixed array whose width is
//! the trait's own parameter, the return stack is a fixed array whose depth
//! is another, and linear memory is a slice the caller lends.

use ::polyasm_format::{
    ir::{Program, Step},
    syscall::{self, Id},
};
use ::polytime_core::{
    Result,
    capability::{Arch, Capabilities, Ground, Instructions, Ordering, Windows},
    environment::Environment,
    machine::{Emitter, Machine},
};
use ::polytime_machine_ebpf::{
    BpfMachine, Insn, Opened, Selected, consts::FRAME_POINTER,
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{BigPrimitive, Primitive, ShortPrimitive, SignedPrimitive},
};

use crate::{
    consts::{HOST_CALL_WIDTH, MACHINE_REGISTERS, STATUS},
    options::UbpfMachineOptions,
    run::{Atomic, Shape, atomic, narrowed, operate, shape, swapped, taken},
};

/// One suspended caller.
///
/// Two numbers, because that is all a return is here: the slot to come back
/// to and the frame pointer to come back with.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Return {
    /// The frame pointer the caller is running with.
    pub pointer: u64,

    /// The slot the caller resumes at.
    pub slot: u32,
}

/// The machine userspace BPF is.
///
/// `REGISTERS` is the guest file, `STEPS` the arena the shared emitter writes
/// into, and `DEPTH` how many suspended callers the return stack holds. All
/// three are const generics because a machine can be hardware and hardware
/// has no heap; this one is not hardware, and is written under the same
/// constraint anyway so that the two machines sharing this instruction set
/// are written the same way.
pub struct UbpfMachine<
    'a,
    const REGISTERS: usize,
    const STEPS: usize,
    const DEPTH: usize,
> {
    bpf: BpfMachine<REGISTERS, STEPS>,
    linear: &'a mut [u8],
    options: UbpfMachineOptions,
    pointer: u64,
    registers: [u64; MACHINE_REGISTERS],
    retired: u64,
    returns: [Return; DEPTH],
}

impl<'a, const REGISTERS: usize, const STEPS: usize, const DEPTH: usize>
    UbpfMachine<'a, REGISTERS, STEPS, DEPTH>
{
    /// Reads a machine that runs in `linear` and spells what `options` asks.
    pub fn new(linear: &'a mut [u8], options: UbpfMachineOptions) -> Self {
        let pointer = u64::from_usize(linear.len());
        Self {
            bpf: BpfMachine::new(options.emission()),
            linear,
            options,
            pointer,
            registers: [0; MACHINE_REGISTERS],
            retired: 0,
            returns: [Return {
                pointer: 0,
                slot: 0,
            }; DEPTH],
        }
    }

    /// Answers every instruction written, in the order it is written.
    #[inline]
    pub fn instructions(&self) -> &[Insn] {
        self.bpf.instructions()
    }

    /// Answers every record that is opened, in the order it is opened.
    #[inline]
    pub fn opened(&self) -> &[Opened] {
        self.bpf.opened()
    }

    /// Answers the policy this machine spells and runs by.
    #[inline]
    pub const fn options(&self) -> &UbpfMachineOptions {
        &self.options
    }

    /// Answers how many instructions the last run retired.
    #[inline]
    pub const fn retired(&self) -> u64 {
        self.retired
    }

    /// Forgets everything written, keeping the policy it is built with.
    #[inline]
    pub fn forget(&mut self) {
        self.bpf.forget();
        self.pointer = u64::from_usize(self.linear.len());
        self.registers = [0; MACHINE_REGISTERS];
        self.retired = 0;
    }

    /// Answers one register, the frame pointer included.
    fn read(&self, register: u8) -> Result<u64> {
        if register == FRAME_POINTER {
            return Ok(self.pointer);
        }
        self.registers
            .get(usize::from(register))
            .copied()
            .ok_or_else(|| error!(InvalidInput, "no register r{register}"))
    }

    /// Writes one register, refusing the frame pointer as the kernel does.
    fn write(&mut self, register: u8, value: u64) -> Result<()> {
        if register == FRAME_POINTER {
            bail!(InvalidInput, "the frame pointer is not writable")
        }
        *self
            .registers
            .get_mut(usize::from(register))
            .ok_or_else(|| error!(InvalidInput, "no register r{register}"))? =
            value;
        Ok(())
    }

    /// Answers the byte range one access names, or refuses it.
    fn cell(&self, base: u8, offset: i16, bytes: u32) -> Result<usize> {
        let address = i64::try_from(self.read(base)?)
            .ok()
            .and_then(|base| base.checked_add(i64::from(offset)))
            .and_then(|address| usize::try_from(address).ok())
            .ok_or_else(|| {
                error!(InvalidInput, "the guest named an address it has not")
            })?;
        if address.saturating_add(bytes.to_usize()) > self.linear.len() {
            bail!(InvalidInput, "the guest addressed past its memory")
        }
        Ok(address)
    }

    /// Reads one little-endian cell of `bytes` bytes.
    fn peek(&self, base: u8, offset: i16, bytes: u32) -> Result<u64> {
        let address = self.cell(base, offset, bytes)?;
        let mut cells = [u8::ZERO; size_of::<u64>()];
        for (index, slot) in cells.iter_mut().take(bytes.to_usize()).enumerate()
        {
            *slot = address
                .checked_add(index)
                .and_then(|at| self.linear.get(at))
                .copied()
                .ok_or_else(|| {
                    error!(InvalidData, "a load reached past the window")
                })?;
        }
        Ok(u64::from_le_bytes(cells))
    }

    /// Writes one little-endian cell of `bytes` bytes.
    #[inline]
    fn poke(
        &mut self,
        base: u8,
        offset: i16,
        bytes: u32,
        value: u64,
    ) -> Result<()> {
        let address = self.cell(base, offset, bytes)?;
        let cells = value.to_le_bytes();
        for (index, byte) in cells.iter().take(bytes.to_usize()).enumerate() {
            let slot = address
                .checked_add(index)
                .and_then(|at| self.linear.get_mut(at))
                .ok_or_else(|| {
                    error!(InvalidData, "a store reached past the window")
                })?;
            *slot = *byte;
        }
        Ok(())
    }

    /// Performs one read-modify-write of memory.
    ///
    /// # One thread is a reason to run it, not a reason to refuse it
    ///
    /// This refused every atomic, saying the runtime is one thread and serves
    /// no atomic step. That is backwards. Indivisibility is a claim about what
    /// another thread can observe in the middle, and a run with no other
    /// thread has no middle anything can observe: the read, the step and the
    /// write back *are* the atomic here, and performing them is exactly
    /// right. Refusing them meant the two machines were not the same machine
    /// after all, because the kernel runs a program holding an atomic and this
    /// would not.
    ///
    /// It also meant no atomic the shared emitter wrote was ever executed by
    /// anything, and that is what let the emitter put `BPF_DW` in the size
    /// field of a four-byte atomic and stay green: the disassembler named the
    /// word, the verifier admitted it, and nothing anywhere read the cell
    /// afterwards to find eight bytes changed where four were asked for.
    ///
    /// # Which register the old value lands in
    ///
    /// The source register, for a fetching operation and for an exchange,
    /// which is the eBPF rule and why the emitter refuses a fetching atomic
    /// whose destination is not its operand. A compare-and-swap answers into
    /// `r0` instead, because `r0` is where it read the expected value from.
    fn atomically(
        &mut self,
        atomic: Atomic,
        base: u8,
        source: u8,
        offset: i16,
        width: u32,
    ) -> Result<()> {
        let wide = width == u64::BITS / u8::BITS;
        let held = self.peek(base, offset, width)?;
        let operand = self.read(source)?;
        match atomic {
            Atomic::CompareAndSwap => {
                let expected = self.read(STATUS)?;
                if narrowed(held, wide) == narrowed(expected, wide) {
                    self.poke(base, offset, width, operand)?;
                }
                self.write(STATUS, held)?;
            }
            Atomic::Exchange => {
                self.poke(base, offset, width, operand)?;
                self.write(source, held)?;
            }
            Atomic::Operate { fetch, operation } => {
                let answer = operate(operation, wide, false, held, operand)?;
                self.poke(base, offset, width, answer)?;
                if fetch {
                    self.write(source, held)?;
                }
            }
        }
        Ok(())
    }

    /// Answers the slot one record's first instruction occupies.
    fn entry(&self, record: u32) -> Result<u32> {
        self.bpf
            .opened()
            .iter()
            .find(|opened| opened.record == record)
            .map(|opened| opened.first)
            .ok_or_else(|| error!(NotFound, "no record {record} is emitted"))
    }

    /// Answers the record one call at `slot` enters.
    fn called(&self, slot: u32) -> Result<u32> {
        self.bpf
            .relocations()
            .iter()
            .find(|relocation| relocation.at == slot)
            .map(|relocation| relocation.record)
            .ok_or_else(|| {
                error!(InvalidData, "a call at slot {slot} names no record")
            })
    }

    /// Serves one helper call, reading its arguments the way eBPF passes
    /// them.
    fn helper(&mut self, ordinal: i32) -> Result<()> {
        let id = u8::try_from(ordinal)
            .ok()
            .and_then(syscall::by_id)
            .ok_or_else(|| error!(Unsupported, "no host call {ordinal}"))?;
        let mut arguments = [0; HOST_CALL_WIDTH];
        let taken = id.params().len();
        for index in 0..taken {
            let name = u8::try_from(index)
                .ok()
                .and_then(|index| index.checked_add(1))
                .ok_or_else(|| {
                    error!(Unsupported, "a helper takes more than a register")
                })?;
            let value = self.read(name)?;
            let slot = arguments.get_mut(index).ok_or_else(|| {
                error!(Unsupported, "a helper takes more than this holds")
            })?;
            *slot = value;
        }
        let mut answers = [0; HOST_CALL_WIDTH];
        let given = id.returns().len();
        let (Some(given_arguments), Some(room)) =
            (arguments.get(..taken), answers.get_mut(..given))
        else {
            bail!(Unsupported, "a helper is wider than this machine holds")
        };
        let answered = Environment::call(
            self,
            u32::from(id.id().to_byte()),
            given_arguments,
            room,
        )?;
        if answered != 0 {
            let answer = answers.first().copied().ok_or_else(|| {
                error!(InvalidData, "a helper answered past what it holds")
            })?;
            self.write(STATUS, answer)?;
        }
        Ok(())
    }
}

impl<const REGISTERS: usize, const STEPS: usize, const DEPTH: usize> Environment
    for UbpfMachine<'_, REGISTERS, STEPS, DEPTH>
{
    /// Answers what userspace BPF can do, which is the same instruction set
    /// under none of the verifier's restrictions.
    ///
    /// Six fields differ from the kernel machine's and nothing else does.
    /// `ground` is hosted rather than virtual, because this runs in a process
    /// and can be handed a pointer to that process's memory. `heap` is true
    /// for the same reason. `linear_bytes` is the window the caller lent
    /// rather than zero, because there is no verifier to demand a proof
    /// before it is addressed. `stack_bytes` is what a caller asked for
    /// rather than five hundred and twelve. `call_depth_limit` is absent,
    /// because a runaway is the `loops` plugin's question. And
    /// `integer_divide` is true by default, because whether a signed divide
    /// exists is a question about which revision of the instruction set the
    /// runtime implements, and the runtime is the one in this crate.
    ///
    /// What this machine requires of a plugin chain follows
    /// [`Capabilities::bounded_loops`] and is not a constant. A machine that
    /// demands every loop be shown to end and names no plugin to show it is
    /// a machine nothing can satisfy: the demand is read against a proof, and
    /// with no plugin asked for, the chain is assembled without one and every
    /// record is declined with nothing said about which proof is missing.
    /// Holding a userspace run to the kernel's numbers turns the demand on,
    /// so it turns the requirement on with it, which is what makes
    /// [`crate::UbpfMachineOptions::as_the_kernel_would`] answer the kernel
    /// machine's own capabilities and not something one field short of them.
    ///
    /// The last two differences are stated here as well, and that is the
    /// finding this pair is built to produce. How many instructions a program
    /// may hold and whether every loop must be shown to end are what a verifier
    /// exists for, they are the whole of what separates a body the kernel will
    /// take from one it will not, and they are now
    /// [`Capabilities::instruction_limit`] and [`Capabilities::bounded_loops`].
    /// With them stated, this machine and `polytime-machine-ebpf` differ in
    /// nothing but what each answers here, no reader of a placement branches on
    /// which of the two it holds.
    ///
    /// # What may take a body away
    ///
    /// [`::polytime_core::capability::Context::None`], inherited from
    /// [`Capabilities::BPF`], and the same answer the kernel machine gives.
    /// [`Self::enter`] runs a record to its `exit` in this process and there
    /// is no point at which it hands the target over: the register file, the
    /// frame pointer and the return stack are this machine's own fields and
    /// could be described to a scheduler, but nothing here suspends and
    /// nothing above it resumes. Answering [`Context::Cooperative`] would name
    /// a yield this runtime does not have.
    fn capabilities(&self) -> Capabilities {
        let mut instructions =
            Instructions::FUSED_BRANCH.union(Instructions::FOLD_IMMEDIATE);
        instructions
            .set(Instructions::INTEGER_DIVIDE, self.options.signed_division);
        Capabilities {
            arch: Arch::Bpf,
            bounded_loops: self.options.bounded_loops,
            ground: Ground::Hosted,
            heap: true,
            held_registers: u32::from(FRAME_POINTER),
            instruction_limit: self.options.instruction_limit,
            instructions,
            requires: if self.options.bounded_loops {
                ::polytime_machine_ebpf::consts::REQUIRES
            } else {
                &[]
            },
            ordering: Ordering::Sequential,
            windows: Windows {
                linear_bytes: u64::from_usize(self.linear.len()),
                stack_base: 0,
                stack_bytes: u64::from(self.options.frame_bytes),
                read_only_bytes: 0,
                max_access_bytes: u64::BITS / u8::BITS,
                call_depth_limit: None,
            },
            ..Capabilities::BPF
        }
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    /// Answers the guest file, which is the front of the eBPF file.
    ///
    /// Not the whole array. This runtime holds all eleven eBPF registers
    /// because the words it runs name them: a conditional move, a
    /// doubled-width sum and a widening multiply are all written with
    /// registers between the guest file and the frame pointer. Those are the
    /// emitter's and not the guest's, so what is answered here stops where
    /// the guest file does, and a caller reading a register back reads one
    /// the guest can name.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        let guest = if REGISTERS < MACHINE_REGISTERS {
            REGISTERS
        } else {
            MACHINE_REGISTERS
        };
        self.registers.get_mut(..guest).unwrap_or_default()
    }

    /// Runs one emitted record in this process and answers its status.
    ///
    /// This is the whole of what the kernel machine refuses. There is no
    /// loader and no attachment: the words this machine wrote are fetched
    /// out of its own arena and executed here, which is what "userspace BPF"
    /// means and why no external runtime is reached for.
    #[::tracing::instrument(
        name = "ubpf_enter",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    )]
    fn enter(&mut self, record: u32) -> Result<u32> {
        let mut slot = self.entry(record)?.to_usize();
        let mut depth = 0_usize;
        self.pointer = u64::from_usize(self.linear.len());
        self.retired = 0;
        loop {
            self.retired += 1;
            let insn = *self.instructions().get(slot).ok_or_else(|| {
                error!(InvalidData, "a run left the program at slot {slot}")
            })?;
            let destination = insn.destination();
            let source = insn.source();
            let immediate = i64::from(insn.immediate).to_unsigned();
            match shape(insn)? {
                Shape::Atomic { width } => {
                    self.atomically(
                        atomic(insn.immediate)?,
                        destination,
                        source,
                        insn.offset,
                        width,
                    )?;
                }
                Shape::Call => {
                    if depth == DEPTH {
                        bail!(
                            StorageFull,
                            "a run called past the {depth} frames it holds"
                        )
                    }
                    let Some(here) = u32::try_from_usize(slot) else {
                        bail!(
                            InvalidData,
                            "a run reached a slot no program can name"
                        )
                    };
                    let entered = self.called(here)?;
                    let frame =
                        self.returns.get_mut(depth).ok_or_else(|| {
                            error!(StorageFull, "a run called past its frames")
                        })?;
                    *frame = Return {
                        pointer: self.pointer,
                        slot: here.saturating_add(u32::ONE),
                    };
                    depth += 1;
                    self.pointer = self
                        .pointer
                        .checked_sub(u64::from(self.options.frame_bytes))
                        .ok_or_else(|| {
                            error!(OutOfMemory, "the guest stack ran out")
                        })?;
                    slot = self.entry(entered)?.to_usize();
                    continue;
                }
                Shape::Continuation => bail!(
                    InvalidData,
                    "a run reached the upper half of a wide constant"
                ),
                Shape::HostCall => {
                    self.helper(insn.immediate)?;
                }
                Shape::Leave => {
                    if depth == 0 {
                        return Ok(low(self.read(STATUS)?));
                    }
                    depth -= 1;
                    let frame =
                        self.returns.get(depth).copied().ok_or_else(|| {
                            error!(StorageFull, "a run left a frame it has not")
                        })?;
                    self.pointer = frame.pointer;
                    slot = frame.slot.to_usize();
                    continue;
                }
                Shape::Load { width } => {
                    let value = self.peek(source, insn.offset, width)?;
                    self.write(destination, value)?;
                }
                Shape::Operate {
                    operation,
                    register,
                    signed,
                    wide,
                } => {
                    let left = self.read(destination)?;
                    let right = if register {
                        self.read(source)?
                    } else {
                        immediate
                    };
                    let value = operate(operation, wide, signed, left, right)?;
                    self.write(destination, value)?;
                }
                Shape::Store { width } => {
                    let value = self.read(source)?;
                    self.poke(destination, insn.offset, width, value)?;
                }
                Shape::Swap { bits, big } => {
                    let value = self.read(destination)?;
                    let value = swapped(value, bits, big)?;
                    self.write(destination, value)?;
                }
                Shape::Transfer {
                    operation,
                    register,
                    wide,
                } => {
                    let left = self.read(destination)?;
                    let right = if register {
                        self.read(source)?
                    } else {
                        immediate
                    };
                    if taken(operation, wide, left, right)? {
                        let Some(next) = i64::try_from_usize(slot)
                            .and_then(|slot| {
                                slot.checked_add(i64::from(insn.offset))
                            })
                            .and_then(|next| next.checked_add(i64::ONE))
                        else {
                            bail!(InvalidData, "a transfer left the program")
                        };
                        slot = usize::try_from(next).map_err(|_| {
                            error!(InvalidData, "a transfer left the program")
                        })?;
                        continue;
                    }
                }
                Shape::Wide => {
                    let upper =
                        self.instructions().get(slot + 1).copied().ok_or_else(
                            || {
                                error!(
                                    InvalidData,
                                    "a wide constant lost its upper half"
                                )
                            },
                        )?;
                    let value = u64::from(insn.immediate.to_unsigned())
                        | (u64::from(upper.immediate.to_unsigned())
                            << u32::BITS);
                    self.write(destination, value)?;
                    slot += 1;
                }
            }
            slot += 1;
        }
    }

    /// Serves the host calls a run in this process can be served here.
    ///
    /// Everything else is refused, because a host call is a service of
    /// whatever stands above this machine and inventing one here would be
    /// answering for a host that never agreed to it.
    fn call(
        &mut self,
        ordinal: u32,
        _arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize> {
        let id = u8::try_from(ordinal)
            .ok()
            .and_then(syscall::by_id)
            .map(|descriptor| descriptor.id())
            .ok_or_else(|| error!(Unsupported, "no host call {ordinal}"))?;
        match id {
            Id::RuntimeCurrentWake | Id::RuntimeWake => Ok(0),
            Id::TimeSleepRaw => {
                if let Some(slot) = answers.first_mut() {
                    *slot = 0;
                }
                Ok(answers.len().min(1))
            }
            Id::RuntimeAbort => {
                bail!(Interrupted, "the guest asked this run to stop")
            }
            id => bail!(Unsupported, "this runtime serves no {id:?}"),
        }
    }
}

impl<const REGISTERS: usize, const STEPS: usize, const DEPTH: usize> Emitter
    for UbpfMachine<'_, REGISTERS, STEPS, DEPTH>
{
    /// The shared emitter's selection, because the words are the same words.
    ///
    /// One instruction set and two machines: what this machine writes is
    /// written by [`BpfMachine`], word for word, so a selection made here is
    /// a selection made there. Naming a type of its own would say the two
    /// spell something differently, and the two places they differ are
    /// [`Environment::capabilities`] and the policy the shared emitter is
    /// handed.
    type Emit = Selected;

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    /// Delegated, because the selection is the shared emitter's.
    #[inline]
    fn select(&self, step: Step, into: &mut [Self::Emit]) -> Result<usize> {
        self.bpf.select(step, into)
    }

    /// Delegated, because the words are the same words.
    ///
    /// The verifier is not in this road at all (nothing above this machine
    /// proves anything about the bytes before they run), and that difference is
    /// stated in [`Environment::capabilities`] and in the policy the shared
    /// emitter holds, which is where a placement reads it. It is not stated
    /// again here, because a second encoder would be a second chance for the
    /// two machines to spell one instruction two ways.
    #[inline]
    fn finish(&self, emits: &[Self::Emit], into: &mut [u8]) -> Result<usize> {
        self.bpf.finish(emits, into)
    }

    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        self.bpf.open(record)
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        self.bpf.close()
    }

    #[inline]
    fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        self.bpf.emit_const(operation, register, value)
    }

    #[inline]
    fn emit_move(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        self.bpf.emit_move(operation, into, from)
    }

    /// Refuses a byte shuffle, for the reason the kernel machine refuses it.
    ///
    /// Delegated rather than defaulted, so the pair answers with one voice: a
    /// userspace run shares an instruction set with the kernel and therefore
    /// shares its refusals, and a machine that declined here with a different
    /// message would make the two look like different targets.
    #[inline]
    fn emit_shuffle(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> Result<()> {
        self.bpf.emit_shuffle(operation, into, left, right, mask)
    }

    /// Refuses a call into a record placed on another machine.
    ///
    /// Delegated for the same reason, and the reason holds here too even
    /// though this runtime is the one in this crate. An eBPF `call` is a
    /// displacement inside one program, so a boundary crossing has to arrive
    /// as a host call, and a host call names a syscall the format declares
    /// rather than a record and a machine. That is the one directive here
    /// that already means "leave this machine", and it is not this one.
    #[inline]
    fn emit_call_foreign(
        &mut self,
        record: u32,
        machine: ::polytime_core::placement::Placed,
    ) -> Result<()> {
        self.bpf.emit_call_foreign(record, machine)
    }

    #[inline]
    fn emit_select(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        self.bpf
            .emit_select(operation, into, condition, when_true, when_false)
    }

    #[inline]
    fn emit_multiply_add(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        self.bpf
            .emit_multiply_add(operation, into, left, right, addend)
    }

    #[inline]
    fn emit_multiply_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.bpf
            .emit_multiply_wide(operation, low, high, left, right)
    }

    #[inline]
    fn emit_add_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left_low: u8,
        left_high: u8,
        right_low: u8,
        right_high: u8,
    ) -> Result<()> {
        self.bpf.emit_add_wide(
            operation, low, high, left_low, left_high, right_low, right_high,
        )
    }

    #[inline]
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.bpf.emit_binary(operation, into, left, right)
    }

    #[inline]
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        self.bpf
            .emit_binary_constant(operation, into, left, immediate)
    }

    #[inline]
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.bpf.emit_load(operation, into, base, offset)
    }

    #[inline]
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.bpf.emit_store(operation, from, base, offset)
    }

    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.bpf.emit_jump(target)
    }

    #[inline]
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        self.bpf
            .emit_branch(operation, left, right, immediate, target)
    }

    #[inline]
    fn emit_label(&mut self, step: u32) -> Result<()> {
        self.bpf.emit_label(step)
    }

    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.bpf.emit_frame_pointer(into)
    }

    #[inline]
    fn emit_call(&mut self, record: u32, arguments: &[u8]) -> Result<()> {
        if !arguments.is_empty() {
            bail!(
                Unsupported,
                "this machine places no call argument, and dropping the ones \
                 a call carries enters the callee with whatever its argument \
                 registers last held"
            )
        }
        self.bpf.emit_call(record, arguments)
    }

    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        self.bpf.emit_call_indirect(register)
    }

    #[inline]
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        self.bpf.emit_host_call(ordinal)
    }

    #[inline]
    fn emit_frame_open(&mut self, bytes: u32, saved: u32) -> Result<()> {
        self.bpf.emit_frame_open(bytes, saved)
    }

    #[inline]
    fn emit_frame_close(&mut self, bytes: u32, saved: u32) -> Result<()> {
        self.bpf.emit_frame_close(bytes, saved)
    }

    #[inline]
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        self.bpf.emit_unary(operation, into, from)
    }

    #[inline]
    fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        self.bpf.emit_memory(helper, destination, source, count)
    }

    #[inline]
    fn emit_memory_constant(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        bytes: u64,
    ) -> Result<bool> {
        self.bpf
            .emit_memory_constant(helper, destination, source, bytes)
    }

    #[inline]
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.bpf.emit_vector(operation, into, left, right)
    }

    #[inline]
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()> {
        self.bpf.emit_atomic(operation, into, base, offset, operand)
    }

    #[inline]
    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        self.bpf.emit_trap(kind, pc)
    }

    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.bpf.emit_return()
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<
    P: Program + ?Sized,
    const REGISTERS: usize,
    const STEPS: usize,
    const DEPTH: usize,
> Machine<P> for UbpfMachine<'_, REGISTERS, STEPS, DEPTH>
{
    /// Delegated, because the selection is the shared emitter's.
    #[inline]
    fn upper_bound(&self, program: &P, record: u32) -> usize {
        Machine::<P>::upper_bound(&self.bpf, program, record)
    }
}

/// The low half of a register, which is what an eBPF exit answers.
///
/// A program's status is the low half of `r0` and the high half is not part
/// of the answer, so dropping it is the reading itself.
#[inline]
const fn low(value: u64) -> u32 {
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}
