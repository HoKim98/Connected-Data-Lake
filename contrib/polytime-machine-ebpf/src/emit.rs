//! The machine that holds an eBPF record, and the word it holds it as.
//!
//! The lowering itself is [`crate::select`]: this module is the machine's own
//! state (its arena, its landings, the transfers and calls it still owes), and
//! the two entry points that read them. What any one step becomes is decided
//! there and never here.
//!
//! Every eBPF instruction is the same sixty-four-bit word, so this machine's
//! arena is an array of [`Insn`], and a branch
//! displacement counts slots rather than bytes. The wide constant load is the
//! one exception and it is spelled as two slots, which is exactly how the
//! kernel reads it.
//!
//! # What eBPF cannot be asked for
//!
//! Three refusals here are not gaps in this crate but properties of the
//! target, and each is stated in [`Machine::capabilities`] before it is met
//! in an emission.
//!
//! A comparison has no instruction: eBPF compares only in a branch, so a
//! directive that wants a comparison in a register becomes a move, a
//! conditional skip and a second move. An arithmetic step reads and writes
//! one register: `dst = dst op src`, never `dst = left op right`, so a
//! three-operand directive whose destination is also its right operand needs
//! a register PolyASM reserves for nobody. And memory is not a window the
//! guest addresses: the frame is five hundred and twelve bytes and everything
//! else needs a pointer the kernel verifier proved, which is a judgement
//! neither this machine nor the trait can make.

use ::polyasm_format::{
    ir::{Program, Step},
    place::{self, Placement},
    register::numbers,
    transfer::calls,
};
use ::polytime_core::{
    Result,
    capability::{Arch, Capabilities, Instructions, Ordering, Windows},
    environment::Environment,
    machine::{Emitter, Machine},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

pub use crate::consts::{INSTRUCTION_BYTES, MAX_STACK_BYTES};
use crate::{
    consts::{FRAME_POINTER, NIBBLE, NO_FRAME_BYTES, UNRESOLVED_TRANSFER},
    select::{self, Assembler, Bytes, Selected, Slots},
};

/// One eBPF instruction word.
///
/// The four fields are the whole encoding, so a caller that wants bytes calls
/// [`Insn::bytes`] and one that wants to assert on what is chosen reads the
/// fields. Keeping them apart is what lets a test say "an unsigned
/// sixty-four-bit divide by a register" rather than "0x3f".
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Insn {
    /// The opcode byte: a class, a source selector, and an operation or a
    /// size and a mode.
    pub opcode: u8,
    /// The destination in the low nibble and the source in the high one.
    pub registers: u8,
    /// The signed displacement, in bytes for an access and in instruction
    /// slots for a transfer.
    pub offset: i16,
    /// The signed immediate, or the low half of a wide constant.
    pub immediate: i32,
}

impl Insn {
    /// The instruction that is all zero, for a slot never written.
    pub const EMPTY: Self = Self {
        opcode: 0,
        registers: 0,
        offset: 0,
        immediate: 0,
    };

    /// Reads one instruction from its four fields.
    #[inline]
    pub const fn new(
        opcode: u8,
        destination: u8,
        source: u8,
        offset: i16,
        immediate: i32,
    ) -> Self {
        Self {
            opcode,
            registers: destination | (source << NIBBLE),
            offset,
            immediate,
        }
    }

    /// Answers this instruction as the eight bytes the kernel reads.
    #[inline]
    pub const fn bytes(&self) -> [u8; INSTRUCTION_BYTES] {
        let offset = self.offset.to_le_bytes();
        let immediate = self.immediate.to_le_bytes();
        [
            self.opcode,
            self.registers,
            offset[0],
            offset[1],
            immediate[0],
            immediate[1],
            immediate[2],
            immediate[3],
        ]
    }

    /// Reads one instruction back out of the eight bytes that spell it.
    ///
    /// The inverse of [`Insn::bytes`] and beside it, so the field layout is
    /// stated once and a reader cannot drift from the writer. It exists
    /// because the two roads into this machine answer different things: a
    /// directive stream leaves its record in an arena of these, and a
    /// selection leaves it in a caller's bytes, so anything that wants to
    /// read a selection back (a runtime that executes it, a walk that counts
    /// what kinds of word a body holds) had nothing to read it with and had
    /// to restate the layout to get one.
    #[inline]
    pub const fn from_bytes(bytes: [u8; INSTRUCTION_BYTES]) -> Self {
        let [
            opcode,
            registers,
            offset,
            offset_high,
            first,
            second,
            third,
            fourth,
        ] = bytes;
        Self {
            opcode,
            registers,
            offset: i16::from_le_bytes([offset, offset_high]),
            immediate: i32::from_le_bytes([first, second, third, fourth]),
        }
    }

    /// Answers the register this instruction writes.
    #[inline]
    pub const fn destination(&self) -> u8 {
        self.registers & ((1 << NIBBLE) - 1)
    }

    /// Answers the register this instruction reads.
    #[inline]
    pub const fn source(&self) -> u8 {
        self.registers >> NIBBLE
    }
}

/// One transfer whose landing is not known when it is written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fixup {
    /// The slot the transfer occupies.
    pub at: u32,
    /// The directed step the transfer reaches.
    pub step: u32,
}

impl Fixup {
    /// The note a slot holds before anything is written into it.
    ///
    /// Zero in both fields, like [`Relocation::EMPTY`] and [`Opened::EMPTY`]:
    /// the arena is fixed and `fixup_count` says how much of it is live, so a
    /// slot past the count is never read and needs no value that means
    /// "absent". A reserved ordinal here would be one, and it would be read
    /// as a step by anything that ever walked the array rather than the
    /// count.
    pub const EMPTY: Self = Self { at: 0, step: 0 };
}

/// One call whose record this machine cannot place.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// The slot the call occupies.
    pub at: u32,
    /// The record the call enters.
    pub record: u32,
    /// The record the call is written in.
    pub within: u32,
}

impl Relocation {
    /// The note naming nothing.
    pub const EMPTY: Self = Self {
        at: 0,
        record: 0,
        within: 0,
    };
}

/// Where one record's instructions sit in the arena.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The record that is opened.
    pub record: u32,
    /// Index of its first slot.
    pub first: u32,
    /// How many slots it took.
    pub count: u32,
    /// Most bytes of frame it reserved at once.
    pub frame_bytes: u32,
}

impl Opened {
    /// The record that is never opened.
    pub const EMPTY: Self = Self {
        record: 0,
        first: 0,
        count: 0,
        frame_bytes: 0,
    };
}

/// The machine eBPF is.
///
/// `REGISTERS` is the guest file the trait carries; a guest register lands on
/// the eBPF register of the same number, so the file can be no wider than
/// [`FRAME_POINTER`]. Where it is narrower, the register just below the frame
/// pointer is free and this machine uses it as the scratch eBPF's
/// two-operand arithmetic needs.
#[derive(Clone, Debug)]
pub struct BpfMachine<const REGISTERS: usize, const STEPS: usize> {
    options: crate::options::BpfMachineOptions,
    code: [Insn; STEPS],
    /// Where each directed step of the open record landed in the arena.
    ///
    /// `None` until [`BpfMachine::emit_label`] marks the step, because slot
    /// zero is a landing a real step takes (the first step of every record
    /// takes it), so a reserved ordinal here would be a landing this machine
    /// could confuse with an unmarked step, and one addition on a target would
    /// turn a real landing into an unmarked one.
    labels: [Option<u32>; STEPS],
    fixups: [Fixup; STEPS],
    relocations: [Relocation; STEPS],
    opened: [Opened; STEPS],
    linear: [u8; 0],
    registers: [u64; REGISTERS],
    written: usize,
    fixup_count: usize,
    relocation_count: usize,
    opened_count: usize,
    steps: u32,
    open: Option<u32>,
    record_slot: usize,
    frame_bytes: u32,
    frame_peak: u32,
}

impl<const REGISTERS: usize, const STEPS: usize> Default
    for BpfMachine<REGISTERS, STEPS>
{
    #[inline]
    fn default() -> Self {
        Self::new(crate::options::BpfMachineOptions::default())
    }
}

impl<const REGISTERS: usize, const STEPS: usize> BpfMachine<REGISTERS, STEPS> {
    /// Reads a machine that spells what `options` asks for.
    #[inline]
    pub const fn new(options: crate::options::BpfMachineOptions) -> Self {
        Self {
            options,
            code: [Insn::EMPTY; STEPS],
            labels: [None; STEPS],
            fixups: [Fixup::EMPTY; STEPS],
            relocations: [Relocation::EMPTY; STEPS],
            opened: [Opened::EMPTY; STEPS],
            linear: [],
            registers: [0; REGISTERS],
            written: 0,
            fixup_count: 0,
            relocation_count: 0,
            opened_count: 0,
            steps: 0,
            open: None,
            record_slot: 0,
            frame_bytes: 0,
            frame_peak: 0,
        }
    }

    /// Answers every instruction written, in the order it is written.
    #[inline]
    pub fn instructions(&self) -> &[Insn] {
        self.code.get(..self.written).unwrap_or_default()
    }

    /// Answers every call whose displacement a linker still owes.
    #[inline]
    pub fn relocations(&self) -> &[Relocation] {
        self.relocations
            .get(..self.relocation_count)
            .unwrap_or_default()
    }

    /// Answers every record that is opened, in the order it is opened.
    #[inline]
    pub fn opened(&self) -> &[Opened] {
        self.opened.get(..self.opened_count).unwrap_or_default()
    }

    /// Answers one record's instructions.
    #[inline]
    pub fn record(&self, record: u32) -> Option<&[Insn]> {
        let opened = self
            .opened()
            .iter()
            .find(|opened| opened.record == record)?;
        let first = opened.first.to_usize();
        self.instructions()
            .get(first..first + opened.count.to_usize())
    }

    /// Answers the policy this machine spells by.
    #[inline]
    pub const fn options(&self) -> &crate::options::BpfMachineOptions {
        &self.options
    }

    /// Takes instruction words this machine did not write, as one record.
    ///
    /// # Why a machine accepts words it did not write
    ///
    /// Everything else here writes into the arena from a directive, so every
    /// word the arena holds is a word this tree chose. A judge reading them
    /// back is this tree checking its own arithmetic against its own
    /// spelling, and the one defect class it cannot see is the two agreeing
    /// with each other and with nothing outside.
    ///
    /// The authoritative eBPF conformance corpus is exactly the outside
    /// answer: instruction words a different project assembled, beside the
    /// number the kernel leaves in `r0` for each of them. Neither half is
    /// reachable through a directive — the words are not this machine's
    /// spelling of anything, and that is the point of them — so without this
    /// there is no way for such a program to be run at all, and the corpus
    /// sat unattached for exactly that reason.
    ///
    /// # What it does not do
    ///
    /// Nothing is validated and nothing is relocated. A word that names no
    /// instruction is a word the runtime reading the arena refuses when it
    /// reaches it, which is where that refusal belongs: this is the arena's
    /// door and not a verifier, and a check written here would be a second
    /// statement of the decoding that the runtime already is.
    ///
    /// The record reserves no frame. The words carry their own stack use in
    /// whatever they do to the frame pointer, and a frame this machine
    /// declared on their behalf would be a number no directive asked for.
    pub fn adopt(&mut self, record: u32, words: &[Insn]) -> Result<()> {
        if self.open.is_some() {
            bail!(
                InvalidInput,
                "words are taken in while a record stands open"
            )
        }
        let first = self.written;
        let Some(slots) = self
            .code
            .get_mut(first..)
            .and_then(|rest| rest.get_mut(..words.len()))
        else {
            bail!(
                OutOfMemory,
                "this machine holds {} further slots and is given {}",
                STEPS.saturating_sub(first),
                words.len()
            )
        };
        slots.copy_from_slice(words);
        let (Some(count), Some(at)) =
            (u32::try_from_usize(words.len()), u32::try_from_usize(first))
        else {
            bail!(OutOfMemory, "this machine holds more slots than one counts")
        };
        let Some(slot) = self.opened.get_mut(self.opened_count) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        *slot = Opened {
            record,
            first: at,
            count,
            frame_bytes: NO_FRAME_BYTES,
        };
        self.opened_count += 1;
        self.written = first.saturating_add(words.len());
        Ok(())
    }

    /// Forgets everything written, keeping the policy it is built with.
    pub fn forget(&mut self) {
        self.written = 0;
        self.fixup_count = 0;
        self.relocation_count = 0;
        self.opened_count = 0;
        self.steps = 0;
        self.open = None;
        self.record_slot = 0;
        self.frame_bytes = NO_FRAME_BYTES;
        self.frame_peak = NO_FRAME_BYTES;
    }

    /// Runs one lowering over this machine's arena and keeps where it left
    /// off.
    ///
    /// The one bridge between the two roads into this machine. A directive is
    /// answered by the same [`Assembler`] a selection is answered by, over this
    /// machine's own arena of [`Insn`] instead of over a caller's bytes, so a
    /// spelling eBPF forced (a comparison that is three instructions, a wide
    /// constant that is two slots) is chosen once and not twice.
    fn assemble<T>(
        &mut self,
        body: impl FnOnce(&mut Assembler<'_, Slots<'_>>) -> Result<T>,
    ) -> Result<T> {
        if self.open.is_none() {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        let Some(written) = u32::try_from_usize(self.written) else {
            bail!(OutOfMemory, "this machine wrote past what a step can count")
        };
        let mut assembler = Assembler::new(
            &self.options,
            REGISTERS,
            Slots::new(&mut self.code),
            written,
        );
        let answer = body(&mut assembler);
        self.written = assembler.written().to_usize();
        answer
    }

    /// Counts one directed step, which is what a transfer's ordinal indexes.
    #[inline]
    fn stepped(&mut self) -> Result<()> {
        let Some(next) = self.steps.checked_add(1) else {
            bail!(OutOfMemory, "a record carries more steps than an ordinal")
        };
        self.steps = next;
        Ok(())
    }

    fn note(&mut self, at: u32, step: u32) -> Result<()> {
        let Some(slot) = self.fixups.get_mut(self.fixup_count) else {
            bail!(OutOfMemory, "this machine holds no further transfer")
        };
        *slot = Fixup { at, step };
        self.fixup_count += 1;
        Ok(())
    }

    fn relocate(&mut self, at: u32, record: u32) -> Result<()> {
        let Some(within) = self.open else {
            bail!(InvalidInput, "a call arrived with no record open")
        };
        let Some(slot) = self.relocations.get_mut(self.relocation_count) else {
            bail!(OutOfMemory, "this machine holds no further call")
        };
        *slot = Relocation { at, record, within };
        self.relocation_count += 1;
        Ok(())
    }
}

impl<const REGISTERS: usize, const STEPS: usize> Environment
    for BpfMachine<REGISTERS, STEPS>
{
    /// Answers what eBPF genuinely cannot do, rather than what is convenient.
    ///
    /// Six answers here are refusals and each is a property of the target.
    /// There is no vector unit and no floating step at all. There is no bulk
    /// memory instruction. There is no signed divide, so `integer_divide`
    /// answers `false` unless a caller has explicitly said its kernel carries
    /// the newer instruction set. There is no heap: a program runs in what it
    /// is given. There are no pages, so a heap could not be grown even if
    /// one exists. And there is no linear window: `linear_bytes` is zero
    /// because the only memory an eBPF program addresses without a
    /// verifier-proven pointer is its own five-hundred-and-twelve-byte frame,
    /// which is what `stack_bytes` states.
    ///
    /// The pointer is thirty-two bits behind a sixty-four-bit word, which is
    /// [`Arch::Bpf`]'s own answer and is why the two fields differ.
    ///
    /// The two verifier limits are stated here as well. A body past the
    /// instruction budget and a body whose loops nothing bounded are both
    /// refused by the loader, and a placement that could not read either would
    /// send them anyway, so both are answers this machine gives before a record
    /// is walked rather than refusals it discovers after.
    ///
    /// # What it requires of a plugin chain
    ///
    /// [`crate::consts::REQUIRES`], which names `loops` and nothing else.
    /// There is no bounds check in this crate and there must not be: every
    /// access a program makes is either inside the frame the kernel lends or
    /// through a pointer the verifier proved, and neither is something an
    /// emission can establish. `cost` and `fuel` are a caller's policy rather
    /// than this machine's correctness. `loops` is named because the kernel
    /// verifier takes a body only where every loop is shown to end, and
    /// naming the plugin *is* the demand: a placement refuses a record whose
    /// loops the chain proved nothing about, and a machine that demanded a
    /// proof while naming nothing to produce it could never be satisfied.
    ///
    /// # What may take a body away
    ///
    /// [`::polytime_core::capability::Context::None`], inherited from
    /// [`Capabilities::BPF`]. An eBPF program runs to its `exit` with nothing
    /// beneath it that can suspend it: there is no yield instruction, the
    /// kernel does not preempt a program in flight, and the verifier's whole
    /// argument that the program ends rests on it running through. A machine
    /// that answered anything wider would be describing a kernel that does not
    /// exist.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        let mut instructions =
            Instructions::FUSED_BRANCH.union(Instructions::FOLD_IMMEDIATE);
        instructions
            .set(Instructions::INTEGER_DIVIDE, self.options.signed_division);
        Capabilities {
            arch: Arch::Bpf,
            requires: crate::consts::REQUIRES,
            held_registers: u32::from(FRAME_POINTER),
            instructions,
            ordering: Ordering::Sequential,
            windows: Windows {
                linear_bytes: 0,
                stack_base: 0,
                stack_bytes: u64::from(self.options.stack_bytes),
                read_only_bytes: 0,
                max_access_bytes: {
                    // SAFETY: the widest access eBPF builds a test at is one
                    // register, and `size_of::<u64>()` is eight.
                    unsafe {
                        u32::from_usize_unchecked(::core::mem::size_of::<u64>())
                    }
                },
            },
            ..Capabilities::BPF
        }
    }

    /// Answers no linear memory, because eBPF addresses none.
    ///
    /// A program reaches its own frame and whatever pointer the kernel handed
    /// it, and neither is a window a caller can lend. Answering an empty
    /// slice is the honest form of that: nothing here is addressable from
    /// outside.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Refuses to run what it wrote.
    ///
    /// An eBPF program runs inside a kernel, reached by loading it and
    /// attaching it to a hook. That is a host service and not an emission, so
    /// it is not this machine's to answer.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "this machine emits eBPF and does not load or attach it"
        )
    }

    /// Refuses a host call, for the same reason it refuses to run.
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        bail!(
            Unsupported,
            "this machine emits eBPF and serves no host call"
        )
    }
}

impl<const REGISTERS: usize, const STEPS: usize> Emitter
    for BpfMachine<REGISTERS, STEPS>
{
    /// One PolyASM step, named rather than encoded.
    ///
    /// A selection carries what a step carries: an operation tag, the guest
    /// registers, the two immediates, the step a transfer names and the guest's
    /// own program counter. [`Insn`] is deliberately not this type, its four
    /// fields carry a resolved register pair and a resolved displacement, and
    /// neither is knowable while one step is being looked at on its own.
    type Emit = Selected;

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    /// Selects the instruction one step becomes, which is the step's names.
    ///
    /// eBPF has no cheaper spelling of a step to choose between (what a
    /// constant costs is decided by the value and not by a policy, and the
    /// choice is made where the value is encoded), so this carries the step
    /// through and weighs nothing. What eBPF cannot spell at all is refused in
    /// [`Machine::finish`], where the encoding happens.
    ///
    /// A call is the one step whose transfer is dropped. `target` here is an
    /// index into this record's own selection, and what a call reaches is a
    /// whole other record; carrying it would let a resolution read a landing
    /// that is not in the selection at all.
    ///
    /// Where it goes is carried all the same, on `callee` and not on
    /// `target`, because the two are different facts and only one of them is
    /// an index into these emits. Nothing on this road can resolve it, so
    /// [`Machine::finish`] refuses a direct call and names the record it
    /// refused; a selection that dropped the ordinal here would leave that
    /// refusal with nothing to say.
    fn select(&self, step: Step, into: &mut [Self::Emit]) -> Result<usize> {
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the instruction the step \
                 at {} becomes",
                step.pc
            )
        };
        *slot = Selected {
            operation: u32::from(step.opcode.tag()),
            registers: numbers(step.registers),
            immediate: step.immediate,
            auxiliary: step.auxiliary,
            target: if calls(step.opcode) {
                None
            } else {
                step.target
            },
            callee: step.callee,
            pc: step.pc,
        };
        Ok(1)
    }

    /// Writes the bytes one selection becomes.
    ///
    /// Every eBPF instruction is the same sixty-four-bit word, so the unit
    /// here is the instruction slot and a transfer's displacement counts
    /// slots rather than bytes; the tail this resolves is
    /// [`Insn::offset`] and not an immediate. That displacement is why this
    /// walks the selection more than once: how many instructions the steps
    /// between a transfer and its landing become is not known while either of
    /// them is being lowered. It keeps no map beside the emits, because the
    /// run one step becomes is decided by its opcode, its operands and this
    /// machine's policy alone, so walking again reproduces the same slots.
    fn finish(&self, emits: &[Self::Emit], into: &mut [u8]) -> Result<usize> {
        let mut assembler =
            Assembler::new(&self.options, REGISTERS, Bytes::new(into), 0);
        for (index, emit) in emits.iter().enumerate() {
            let distance = match emit.target {
                Some(target) => Some(select::distance(
                    &self.options,
                    REGISTERS,
                    emits,
                    index,
                    target,
                )?),
                None => None,
            };
            assembler.lower(emit, distance)?;
        }
        Ok(assembler
            .written()
            .to_usize()
            .saturating_mul(INSTRUCTION_BYTES))
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "ebpf_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opens while another stands open")
        }
        if self.opened_count == STEPS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        if REGISTERS > FRAME_POINTER.to_usize() {
            bail!(
                InvalidInput,
                "eBPF holds {FRAME_POINTER} writable registers and is asked \
                 for a guest file of {REGISTERS}"
            )
        }
        self.open = Some(record);
        self.record_slot = self.written;
        self.fixup_count = 0;
        self.steps = 0;
        self.frame_bytes = NO_FRAME_BYTES;
        self.frame_peak = NO_FRAME_BYTES;
        self.labels = [None; STEPS];
        Ok(())
    }

    /// Writes every displacement the record now knows and answers its bytes.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "ebpf_close",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a record closed with none open")
        };
        for index in 0..self.fixup_count {
            let Some(fixup) = self.fixups.get(index).copied() else {
                bail!(InvalidData, "a transfer is counted but never written")
            };
            let Some(landing) =
                self.labels.get(fixup.step.to_usize()).copied().flatten()
            else {
                bail!(
                    InvalidData,
                    "a transfer reaches step {}, which is never marked",
                    fixup.step
                )
            };
            let distance = i64::from(landing) - i64::from(fixup.at) - 1;
            let Ok(distance) = i16::try_from(distance) else {
                bail!(
                    InvalidData,
                    "a transfer reaches further than eBPF's signed halfword \
                     displacement spells"
                )
            };
            let Some(transfer) = self.code.get_mut(fixup.at.to_usize()) else {
                bail!(
                    InvalidData,
                    "a transfer names an instruction not written"
                )
            };
            transfer.offset = distance;
        }
        let (Some(count), Some(first)) = (
            self.written
                .checked_sub(self.record_slot)
                .and_then(u32::try_from_usize),
            u32::try_from_usize(self.record_slot),
        ) else {
            bail!(OutOfMemory, "this machine wrote past what a step can count")
        };
        let Some(slot) = self.opened.get_mut(self.opened_count) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        *slot = Opened {
            record,
            first,
            count,
            frame_bytes: self.frame_peak,
        };
        self.opened_count += 1;
        self.fixup_count = 0;
        Ok(count.to_usize().saturating_mul(INSTRUCTION_BYTES))
    }

    /// Directs a constant into a register.
    ///
    /// eBPF spells a constant at sixty-four bits and no wider, so a value
    /// past that is refused here. Truncating would place a different number
    /// and leave the emitted word looking well formed.
    ///
    /// Which file the constant is bound for is asked before anything is
    /// written. A walk classifies `FConst64` and `Xconst64` as the same kind
    /// of directive and hands both to this method, and the register number
    /// alone does not say them apart, so a machine that read only the number
    /// wrote the bits of a double into an integer register. That word
    /// disassembles and the kernel verifier takes it, which is why the
    /// refusal has to be made here and cannot be discovered later.
    ///
    /// # Which rows this directive is for
    ///
    /// [`place::placement`] answers it, and asking the register file is not
    /// that question. eBPF has one file, so *every* row this target spells
    /// and several hundred it does not are integer rows and passed: a
    /// big-endian atomic add, a jump table and a population count all came
    /// out of here as `mov r1, 1`, and the census walking the selection road
    /// could not see it because that road never reaches this method with such
    /// a row.
    ///
    /// The relocated constant is refused rather than written. `Xpcadd` places
    /// what a relocation resolved, which is an address of the linked PolyASM
    /// image, and an eBPF program names no such address: a call is a
    /// displacement inside the one program, and every other pointer is one
    /// the verifier proved. There is a `mov` to write and no number to write
    /// in it.
    #[inline]
    fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        let opcode = select::named(operation)?;
        select::integral(opcode)?;
        match place::placement(opcode) {
            None => bail!(
                InvalidInput,
                "{opcode:?} places no constant, and this directive writes the \
                 rows the registry names as constants"
            ),
            Some(Placement::Relocation) => bail!(
                Unsupported,
                "{opcode:?} places the address a relocation resolved in the \
                 linked image, and an eBPF program names no such address"
            ),
            Some(Placement::Opcode(named)) if named != value => bail!(
                InvalidInput,
                "{opcode:?} names the value {named} in the opcode itself and \
                 this directive carries {value}"
            ),
            Some(Placement::Opcode(_) | Placement::Immediate) => {}
        }
        let Ok(narrow) = u64::try_from(value) else {
            bail!(Unsupported, "no eBPF constant is that wide")
        };
        self.assemble(|assembler| assembler.constant(register, narrow))?;
        self.stepped()
    }

    /// Directs one register's value into another.
    ///
    /// Which rows those are is [`place::moves`]'s answer. Asking the register
    /// file is a different question and is the whole of what stands in for it
    /// otherwise: eBPF has one file, so every integer row in the registry
    /// passes and a negate, a byte swap and a branch each come out of here a
    /// plain carry with the operation dropped.
    ///
    /// The file is still asked, for the reason [`Emitter::emit_const`]
    /// states: `Vmov` and `Xmov` carry the same two register numbers and mean
    /// different registers, and this target holds only one of the files.
    #[inline]
    fn emit_move(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        let opcode = select::named(operation)?;
        select::integral(opcode)?;
        if !place::moves(opcode) {
            bail!(
                InvalidInput,
                "{opcode:?} is not one of the three rows the registry names \
                 as a carry between two registers of one file"
            )
        }
        self.assemble(|assembler| assembler.moved(into, from))?;
        self.stepped()
    }

    /// Refuses a byte shuffle, because there are no bytes to shuffle.
    ///
    /// Stated here rather than left to the trait's default, so the refusal
    /// carries this target's reason and not a generic one. eBPF has one file
    /// of eleven sixty-four-bit registers and no vector unit at all, and a
    /// shuffle is not a step a scalar machine can approximate: it permutes
    /// sixteen bytes by a constant, which is sixteen extracts and sixteen
    /// inserts here, and the register file leaves nowhere to build them.
    /// A machine that wrote that run would be answering a directive with a
    /// subroutine.
    #[inline]
    fn emit_shuffle(
        &mut self,
        operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
        _mask: u128,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "eBPF has no vector unit, so {operation} names a permutation of \
             sixteen byte lanes this instruction set holds none of"
        )
    }

    /// Refuses a call into a record placed on another machine.
    ///
    /// Also stated here rather than defaulted. An eBPF program leaves itself
    /// in exactly two ways: a `call` to a displacement inside the same
    /// program, and a `call` to a helper the *kernel* publishes. The first
    /// cannot reach another machine by construction, and the second is not
    /// extensible: the helper table is the running kernel's, so there is no
    /// number this machine could write that means "enter the record the
    /// placement put elsewhere". A seam here would have to be a helper that
    /// does not exist, which is why `polytime-machine-wasm` can spell one (an
    /// import is a name the embedder supplies) and this cannot.
    #[inline]
    fn emit_call_foreign(
        &mut self,
        record: u32,
        machine: ::polytime_core::placement::Placed,
    ) -> Result<()> {
        match machine.machine() {
            Some(index) => bail!(
                Unsupported,
                "record {record} is placed on machine {index}, and eBPF \
                 reaches out of a program only through a helper the running \
                 kernel publishes; no helper number means `enter a record \
                 elsewhere`"
            ),
            None => bail!(
                Unsupported,
                "record {record} is stepped rather than emitted here, and \
                 eBPF reaches out of a program only through a helper the \
                 running kernel publishes; no helper number means `enter a \
                 record elsewhere`"
            ),
        }
    }

    /// Directs a conditional move.
    #[inline]
    fn emit_select(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler
                .selected(operation, into, condition, when_true, when_false)
        })?;
        self.stepped()
    }

    /// Directs a multiply that accumulates into a fourth register.
    #[inline]
    fn emit_multiply_add(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.multiply_add(operation, into, left, right, addend)
        })?;
        self.stepped()
    }

    /// Directs a product twice as wide as either operand.
    #[inline]
    fn emit_multiply_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.multiply_wide(operation, low, high, left, right)
        })?;
        self.stepped()
    }

    /// Directs a sum or a difference twice as wide as a register.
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
        self.assemble(|assembler| {
            assembler.add_wide(
                operation, low, high, left_low, left_high, right_low,
                right_high,
            )
        })?;
        self.stepped()
    }

    /// Directs a three-operand step, as the two-operand run eBPF has.
    #[inline]
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.binary(operation, into, left, right)
        })?;
        self.stepped()
    }

    /// Directs a step whose right operand is a constant.
    #[inline]
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.binary_constant(operation, into, left, immediate)
        })?;
        self.stepped()
    }

    /// Directs a load, widened afterwards where the tag asked for a sign.
    #[inline]
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.load(operation, into, base, offset)
        })?;
        self.stepped()
    }

    /// Directs a store of one register into memory.
    #[inline]
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.store(operation, from, base, offset)
        })?;
        self.stepped()
    }

    /// Directs an unconditional transfer, noting the landing it owes.
    ///
    /// The displacement is written unresolved because a directive stream
    /// names its landing by ordinal and the ordinal may not are
    /// directed yet. [`Machine::close`] writes the real one.
    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        let at =
            self.assemble(|assembler| assembler.jump(UNRESOLVED_TRANSFER))?;
        self.note(at, target)?;
        self.stepped()
    }

    /// Directs a fused compare and branch, noting the landing it owes.
    #[inline]
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                operation,
                left,
                right,
                immediate,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, target)?;
        self.stepped()
    }

    /// Marks where the step a transfer names will be fetched.
    fn emit_label(&mut self, step: u32) -> Result<()> {
        if self.open.is_none() {
            bail!(InvalidInput, "a label arrived with no record open")
        }
        if step != self.steps {
            bail!(
                InvalidInput,
                "a label names step {step} while standing before step {}",
                self.steps
            )
        }
        let Some(slot) = self.labels.get_mut(step.to_usize()) else {
            bail!(OutOfMemory, "this machine holds no further landing")
        };
        let Some(at) = u32::try_from_usize(self.written) else {
            bail!(OutOfMemory, "this machine wrote past what a step can count")
        };
        *slot = Some(at);
        Ok(())
    }

    /// Directs the frame pointer into a register.
    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.assemble(|assembler| assembler.frame_pointer(into))?;
        self.stepped()
    }

    /// Directs a call and leaves its displacement to a linker.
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
        let at = self.assemble(|assembler| assembler.call())?;
        self.relocate(at, record)?;
        self.stepped()
    }

    /// Refuses an indirect call, because eBPF has none.
    ///
    /// A program reaches another program only through a tail call into a
    /// program array, which replaces the caller rather than returning to it,
    /// and which is a helper call and not a transfer. There is no spelling of
    /// "enter whatever record this register names" at all.
    #[inline]
    fn emit_call_indirect(&mut self, _register: u8) -> Result<()> {
        bail!(
            Unsupported,
            "eBPF has no indirect call: a tail call replaces the caller and \
             never returns to it"
        )
    }

    /// Directs a call of a kernel helper by ordinal.
    #[inline]
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        self.assemble(|assembler| assembler.host_call(ordinal))?;
        self.stepped()
    }

    /// Accounts for a frame reservation without writing an instruction.
    ///
    /// eBPF has no stack pointer a program may move. The frame is a fixed
    /// window the verifier sizes from the offsets the program actually names,
    /// so a reservation is a fact to be checked against the ceiling rather
    /// than an instruction to be written, and the check is
    /// [`crate::select::reserved`] because a selection makes the same one.
    fn emit_frame_open(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        let (held, peak) = select::reserved(
            self.frame_bytes,
            self.frame_peak,
            bytes,
            self.options.stack_bytes,
        )?;
        self.frame_bytes = held;
        self.frame_peak = peak;
        self.stepped()
    }

    /// Accounts for a frame release without writing an instruction.
    fn emit_frame_close(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        self.frame_bytes = select::released(self.frame_bytes, bytes)?;
        self.stepped()
    }

    /// Directs a widening, a negation or a byte swap.
    #[inline]
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        self.assemble(|assembler| assembler.unary(operation, into, from))?;
        self.stepped()
    }

    /// Refuses a vector step, because eBPF has no vector unit.
    #[inline]
    fn emit_vector(
        &mut self,
        operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "eBPF has no vector unit, so opcode {operation} cannot be spelled"
        )
    }

    /// Directs an atomic step.
    #[inline]
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.atomic(operation, into, base, offset, operand)
        })?;
        self.stepped()
    }

    /// Directs a refusal as the only refusal eBPF has: a status and an exit.
    ///
    /// The program counter the step stood at has nowhere to go and is
    /// dropped, which is a loss the trait cannot express.
    #[inline]
    fn emit_trap(&mut self, kind: u32, _pc: u32) -> Result<()> {
        self.assemble(|assembler| assembler.trap(kind))?;
        self.stepped()
    }

    /// Directs a return, which eBPF spells as an exit.
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.assemble(|assembler| assembler.returned())?;
        self.stepped()
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized, const REGISTERS: usize, const STEPS: usize> Machine<P>
    for BpfMachine<REGISTERS, STEPS>
{
    /// One selected step per step, because a selection carries names.
    ///
    /// Exact rather than generous: [`Machine::select`] answers one emit for
    /// one step whatever eBPF then spells it as, so a caller that lends this
    /// lends neither too little nor room that goes unwritten. How many
    /// *instructions* those emits become is a different number entirely, and
    /// it is [`Machine::finish`] that answers it, in bytes, once the whole
    /// selection is in hand.
    #[inline]
    fn upper_bound(&self, program: &P, record: u32) -> usize {
        program.steps(record).to_usize()
    }
}
