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
    environment::{Calling, Environment},
    machine::{Emitter, Machine},
};
use ::polytime_machine_ebpf::{
    BpfMachine, Insn, Opened, Selected,
    consts::{FIRST_PRESERVED, FRAME_POINTER},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{BigPrimitive, Primitive, ShortPrimitive, SignedPrimitive},
};

use crate::{
    consts::{HOST_CALL_WIDTH, MACHINE_REGISTERS, PRESERVED_REGISTERS, STATUS},
    options::UbpfMachineOptions,
    run::{
        Atomic, Shape, atomic, extended, narrowed, operate, shape, swapped,
        taken, widened,
    },
};

/// One suspended caller.
///
/// The slot to come back to, the frame pointer to come back with, and what
/// the registers a call preserves held while the caller was running.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Return {
    /// The frame pointer the caller is running with.
    pub pointer: u64,

    /// The slot the caller resumes at.
    pub slot: u32,

    /// What the caller's preserved registers held when it called.
    ///
    /// eBPF's calling convention divides the file: `r0` answers, `r1` through
    /// `r5` are the arguments a callee may spend, and
    /// [`::polytime_machine_ebpf::consts::FIRST_PRESERVED`] up to the frame
    /// pointer are the caller's to get back. The kernel's own interpreter
    /// gives a called body a register file of its own and its compilers spill
    /// these four into the callee's frame; either way the caller reads them
    /// back unchanged, and this machine gave the callee the caller's file and
    /// kept nothing.
    ///
    /// Upstream's `call_local` is the case that says so: its callee clears
    /// these four before answering and its caller reads one of them back
    /// afterwards. This runtime answered `-1` where the kernel answers `1`.
    pub preserved: [u64; PRESERVED_REGISTERS],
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
                preserved: [0; PRESERVED_REGISTERS],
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

    /// Takes instruction words this machine did not write, as one record.
    ///
    /// Delegated, because the arena is the emitting machine's and the words
    /// are the same words. It stands here because this is the machine that
    /// *runs* an arena: an outside program reaches a run through this door
    /// and through no other, and the reason a machine has such a door at all
    /// is written on [`BpfMachine::adopt`].
    ///
    /// A record taken in this way is entered exactly as an emitted one is.
    /// [`Machine::enter`] finds it the same way, because it reads
    /// [`Self::opened`] and not how a record came to be there.
    ///
    /// [`Machine::enter`]: ::polytime_core::machine::Machine::enter
    #[inline]
    pub fn adopt(&mut self, record: u32, words: &[Insn]) -> Result<()> {
        self.bpf.adopt(record, words)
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
    /// right. Refusing them makes the two machines two machines, because the
    /// kernel runs a program holding an atomic and a refusing runtime stops
    /// on one.
    ///
    /// It also leaves every atomic the shared emitter writes unrun, which is
    /// what lets an emitter put `BPF_DW` in the size field of a four-byte
    /// atomic and stay green: the disassembler names the word, the verifier
    /// admits it, and nothing reads the cell afterwards to find eight bytes
    /// changed where four are asked for.
    ///
    /// # Which register the value the cell held lands in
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

    /// Answers the slot one local call at `slot` enters.
    ///
    /// Two channels name it and the relocation table is read first, because
    /// that is the one the emitter beside this runtime fills: it writes a call
    /// with an empty immediate and a relocation naming the record, since the
    /// displacement between the two records is not known when the word is
    /// written. A word carrying both would otherwise be read the other way,
    /// and an empty immediate is a legal displacement — it names the very next
    /// instruction — so the two readings collide at exactly the word this
    /// emitter writes.
    ///
    /// The word's own immediate is the second answer and it is the whole of
    /// what a program from anywhere else carries: eBPF names a local call's
    /// target as a count of instruction slots from the word after the call.
    /// This machine read the relocation table alone and answered "names no
    /// record" for every call in a program it did not write, which is what
    /// upstream's corpus said on the first run it ever had. A `call` is not a
    /// word this runtime lacks — it is a word it ran only for itself.
    fn landing(&self, slot: u32, immediate: i32) -> Result<u32> {
        if let Some(relocation) = self
            .bpf
            .relocations()
            .iter()
            .find(|relocation| relocation.at == slot)
        {
            return self.entry(relocation.record);
        }
        let landed = i64::from(slot)
            .checked_add(i64::from(immediate))
            .and_then(|landed| landed.checked_add(i64::ONE))
            .and_then(|landed| u32::try_from(landed).ok());
        landed.ok_or_else(|| {
            error!(
                InvalidData,
                "a call at slot {slot} names {immediate} slots away, which is \
                 no slot a program holds"
            )
        })
    }
}

impl<const REGISTERS: usize, const STEPS: usize, const DEPTH: usize> Environment
    for UbpfMachine<'_, REGISTERS, STEPS, DEPTH>
{
    /// Answers what userspace BPF can do, which is the same instruction set
    /// under none of the verifier's restrictions.
    ///
    /// Five fields differ from the kernel machine's and nothing else does.
    /// `ground` is hosted rather than virtual, because this runs in a process
    /// and can be handed a pointer to that process's memory. `heap` is true
    /// for the same reason. `linear_bytes` is the window the caller lent
    /// rather than zero, because there is no verifier to demand a proof
    /// before it is addressed. `stack_bytes` is what a caller asked for
    /// rather than five hundred and twelve. And
    /// `integer_divide` is true by default, because whether a signed divide
    /// exists is a question about which revision of the instruction set the
    /// runtime implements, and the runtime is the one in this crate.
    ///
    /// [`Capabilities::requires`] is the last difference and the one this
    /// pair is built to produce. It is empty here and it is
    /// [`::polytime_machine_ebpf::consts::REQUIRES`] on the kernel machine,
    /// and that one field is the whole of what a verifier is to a placement:
    /// the kernel machine names `Role::Loops`, `Demands::met_by` reads the
    /// chain's verdict for that role, and a record whose loops nothing proved
    /// to end is declined before it is walked. A userspace run has no loader
    /// above it, names nobody, and takes the body.
    ///
    /// Naming the role *is* the demand, and no field of this machine's says
    /// it a second time. Whether a body's loops are bounded is a question
    /// answered over the body's own steps, which is a plugin's subject and
    /// never a machine's; a `bounded_loops` beside the name is a second
    /// answer to one question and is gone. So is every ceiling: how many
    /// instructions a body may hold and how deep it may call are numbers a
    /// check enforces, so they are a plugin's too.
    ///
    /// This is therefore the one answer
    /// [`crate::UbpfMachineOptions::as_the_kernel_would`] does not reach.
    /// That policy changes numbers, and the plugin chain is not a number this
    /// machine holds.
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
            ground: Ground::Hosted,
            heap: true,
            held_registers: u32::from(FRAME_POINTER),
            instructions,
            requires: &[],
            ordering: Ordering::Sequential,
            windows: Windows {
                linear_bytes: u64::from_usize(self.linear.len()),
                stack_base: 0,
                stack_bytes: u64::from(self.options.frame_bytes),
                read_only_bytes: 0,
                max_access_bytes: u64::BITS / u8::BITS,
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
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "ubpf_enter",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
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
                    let entered = self.landing(here, insn.immediate)?;
                    let mut preserved = [0; PRESERVED_REGISTERS];
                    for (slot, name) in
                        preserved.iter_mut().zip(FIRST_PRESERVED..FRAME_POINTER)
                    {
                        *slot = self.read(name)?;
                    }
                    let frame =
                        self.returns.get_mut(depth).ok_or_else(|| {
                            error!(StorageFull, "a run called past its frames")
                        })?;
                    *frame = Return {
                        pointer: self.pointer,
                        slot: here.saturating_add(u32::ONE),
                        preserved,
                    };
                    depth += 1;
                    self.pointer = self
                        .pointer
                        .checked_sub(u64::from(self.options.frame_bytes))
                        .ok_or_else(|| {
                            error!(OutOfMemory, "the guest stack ran out")
                        })?;
                    slot = entered.to_usize();
                    continue;
                }
                Shape::Continuation => bail!(
                    InvalidData,
                    "a run reached the upper half of a wide constant"
                ),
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
                    for (held, name) in frame
                        .preserved
                        .iter()
                        .zip(FIRST_PRESERVED..FRAME_POINTER)
                    {
                        self.write(name, *held)?;
                    }
                    slot = frame.slot.to_usize();
                    continue;
                }
                Shape::Load { signed, width } => {
                    let value = self.peek(source, insn.offset, width)?;
                    let value = if signed {
                        widened(value, width)?
                    } else {
                        value
                    };
                    self.write(destination, value)?;
                }
                Shape::Extend { bits, wide } => {
                    let value = self.read(source)?;
                    let value = extended(value, bits, wide)?;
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
                Shape::StoreImmediate { width } => {
                    self.poke(destination, insn.offset, width, immediate)?;
                }
                Shape::Swap { bits, order } => {
                    let value = self.read(destination)?;
                    let value = swapped(value, bits, order)?;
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
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        let Calling {
            ordinal,
            arguments: _,
            answers,
        } = calling;
        let id = u8::try_from(ordinal)
            .ok()
            .and_then(syscall::by_id)
            .map(|descriptor| descriptor.id())
            .ok_or_else(|| error!(Unsupported, "no host call {ordinal}"))?;
        match id {
            Id::TimeSleepRaw => {
                if let Some(slot) = answers.first_mut() {
                    *slot = 0;
                }
                Ok(answers.len().min(1))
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
    /// and never a record and a machine. That is the one directive here
    /// that means "leave this machine", and it is not this one.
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

    /// Forwards to the eBPF machine this wraps, so the refusal a bulk row
    /// earns is that machine's sentence and not the trait's silence.
    ///
    /// The trait refuses by default, so a wrapper that left this alone would
    /// answer for a target it does not speak for: the two refusals carry the
    /// same kind and the same opcode, and the one that says why would never
    /// be reached.
    #[inline]
    fn emit_memory_copy(
        &mut self,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        self.bpf.emit_memory_copy(destination, source, count)
    }

    #[inline]
    fn emit_memory_move(
        &mut self,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        self.bpf.emit_memory_move(destination, source, count)
    }

    #[inline]
    fn emit_memory_set(
        &mut self,
        destination: u8,
        fill: u8,
        count: u8,
    ) -> Result<()> {
        self.bpf.emit_memory_set(destination, fill, count)
    }

    #[inline]
    fn emit_memory_compare(
        &mut self,
        into: u8,
        left: u8,
        right: u8,
        count: u8,
    ) -> Result<()> {
        self.bpf.emit_memory_compare(into, left, right, count)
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

    /// Refuses an ePipe host run because userspace BPF has no instruction or
    /// role-specific ABI for it.
    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        _operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "userspace BPF has no ePipe host-run instruction"
        )
    }

    /// Refuses a runtime work read because userspace BPF has no instruction
    /// or role-specific ABI for it.
    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        _operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "userspace BPF has no runtime work-read instruction"
        )
    }

    /// Refuses a runtime work abort because userspace BPF has no instruction
    /// or role-specific ABI for it.
    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        _operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "userspace BPF has no runtime work-abort instruction"
        )
    }

    /// Refuses a targeted runtime wake because userspace BPF has no
    /// instruction or role-specific ABI for it.
    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        _operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "userspace BPF has no targeted runtime work-wake instruction"
        )
    }

    /// Refuses a current-work runtime wake because userspace BPF has no
    /// instruction or role-specific ABI for it.
    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        _operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "userspace BPF has no current runtime work-wake instruction"
        )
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

#[cfg(test)]
mod tests {
    use ::polyasm_format::{
        bank::IntegerFile,
        operands::carried,
        register::{Banked, Register},
    };
    use ::wasm_direct_core::error::ErrorKind;

    use super::{Emitter, UbpfMachine, UbpfMachineOptions};

    /// Every host-runtime role absent from userspace BPF is refused by its
    /// own opcode entry and carries its own refusal.
    #[test]
    fn dedicated_host_runtime_rows_are_independently_refused() {
        let mut linear = [0_u8; 64];
        let mut machine = UbpfMachine::<8, 16, 1>::new(
            &mut linear,
            UbpfMachineOptions::default(),
        );
        let epipe = Emitter::emit_EpipeRunHost(
            &mut machine,
            &carried::EpipeRunHost {
                answer: Banked {
                    register: Register::R0,
                    file: IntegerFile,
                },
                return_slot: Banked {
                    register: Register::R1,
                    file: IntegerFile,
                },
                command_pointer: Banked {
                    register: Register::R2,
                    file: IntegerFile,
                },
                command_length: Banked {
                    register: Register::R3,
                    file: IntegerFile,
                },
            },
        )
        .expect_err("userspace BPF must refuse an ePipe host run");
        let read = Emitter::emit_RuntimeWorkRead(
            &mut machine,
            &carried::RuntimeWorkRead {
                answer: Banked {
                    register: Register::R4,
                    file: IntegerFile,
                },
            },
        )
        .expect_err("userspace BPF must refuse a runtime work read");
        let abort = Emitter::emit_RuntimeWorkAbort(
            &mut machine,
            &carried::RuntimeWorkAbort {
                target: Banked {
                    register: Register::R5,
                    file: IntegerFile,
                },
            },
        )
        .expect_err("userspace BPF must refuse a runtime work abort");
        let wake = Emitter::emit_RuntimeWorkWake(
            &mut machine,
            &carried::RuntimeWorkWake {
                target: Banked {
                    register: Register::R6,
                    file: IntegerFile,
                },
            },
        )
        .expect_err("userspace BPF must refuse a targeted runtime work wake");
        let wake_current = Emitter::emit_RuntimeWorkWakeCurrent(
            &mut machine,
            &carried::RuntimeWorkWakeCurrent {},
        )
        .expect_err("userspace BPF must refuse a current runtime work wake");

        assert!(matches!(epipe.kind(), ErrorKind::Unsupported));
        assert!(matches!(read.kind(), ErrorKind::Unsupported));
        assert!(matches!(abort.kind(), ErrorKind::Unsupported));
        assert!(matches!(wake.kind(), ErrorKind::Unsupported));
        assert!(matches!(wake_current.kind(), ErrorKind::Unsupported));
    }
}
