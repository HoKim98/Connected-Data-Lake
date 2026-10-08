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
//! directive that wants a comparison in a register becomes a conditional
//! branch between two moves. An arithmetic step reads and writes
//! one register: `dst = dst op src`, never `dst = left op right`, so a
//! three-operand directive whose destination is also its right operand needs
//! a register PolyASM reserves for nobody. And memory is not a window the
//! guest addresses: the frame is five hundred and twelve bytes and everything
//! else needs a pointer the kernel verifier proved, which is a judgement
//! neither this machine nor the trait can make.

use ::polyasm_format::{executable::Opcode, ir::Program, operands::OpCode};
use ::polytime_core::{
    Result,
    capability::{Arch, Capabilities, Instructions, Ordering, Windows},
    environment::{Calling, Environment},
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Selecting,
        Trapped,
    },
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

pub use crate::consts::{INSTRUCTION_BYTES, MAX_STACK_BYTES};
use crate::{
    consts::{
        FRAME_POINTER, NIBBLE, NO_FRAME_BYTES, REFUSED_STATUS,
        UNRESOLVED_TRANSFER,
    },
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

/// One address of the linked allocation whose pointer a loader still owes.
///
/// Not a [`Relocation`], and the two must never share a list. A call names a
/// record inside this program and its answer is a displacement any consumer
/// of the arena computes itself. A linked-data address names a byte outside
/// every record and its answer is a map value only the loading kernel owns,
/// so a consumer patches calls and hands these on untouched — one list
/// holding both would make every reader restate which kind each entry is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DataRelocation {
    /// The slot the first wide-constant word occupies.
    pub at: u32,
    /// The byte of the linked allocation the address names.
    pub data_offset: u32,
}

impl DataRelocation {
    /// The note naming nothing.
    pub const EMPTY: Self = Self {
        at: 0,
        data_offset: 0,
    };
}

/// One address of a numbered data object whose placement a binder still owes.
///
/// Not a [`DataRelocation`], and the two must never share a list. A resolved
/// site names the byte of the linked allocation a loader patches a map-value
/// pointer for, and the loader needs nothing else. This site names a byte of
/// one *data object*, and which byte of the allocation that is depends on
/// where the linker laid that object — knowledge no emitter holds. The
/// object's number is not that byte: an image numbering its objects zero and
/// one says nothing about how many bytes apart they begin, so a reader
/// spending the number as the byte would aim every object's address at the
/// allocation's first bytes. [`BpfMachine::bind_data`] is where a site of
/// this kind becomes a resolved one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SymbolRelocation {
    /// The slot the first wide-constant word occupies.
    pub at: u32,
    /// The data object of the image, as the image numbers its objects.
    pub target_index: u32,
    /// How far into that object the address points, in bytes.
    pub target_offset: u32,
}

impl SymbolRelocation {
    /// The note naming nothing.
    pub const EMPTY: Self = Self {
        at: 0,
        target_index: 0,
        target_offset: 0,
    };
}

/// Where one numbered data object begins in the linked allocation.
///
/// The one number [`BpfMachine::bind_data`] needs and cannot compute: the
/// image numbers its objects and the emitter records those numbers, but only
/// the linker that laid the objects out in the linked allocation knows the
/// byte each of them begins at.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DataBinding {
    /// The data object of the image, as the image numbers its objects.
    pub target_index: u32,
    /// The byte of the linked allocation where that object begins.
    pub base_offset: u32,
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
/// X0 through X8 occupy native R1 through R9. Native R0 holds instruction
/// temporaries and the native return value. Kernel entry and local calls
/// therefore receive the first PolyASM argument in the same register, R1.
/// X5 through X8 occupy Linux's callee-saved R6 through R9.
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
    frame_labels: [Option<u32>; STEPS],
    falls_through: bool,
    fixups: [Fixup; STEPS],
    relocations: [Relocation; STEPS],
    data_relocations: [DataRelocation; STEPS],
    symbol_relocations: [SymbolRelocation; STEPS],
    opened: [Opened; STEPS],
    packet_records: [Option<crate::packet::Record>; STEPS],
    packet_count: usize,
    private_spills: [Option<::polyasm_format::spill::Slot>; STEPS],
    private_restores: [Option<::polyasm_format::spill::Slot>; STEPS],
    linear: [u8; 0],
    registers: [u64; REGISTERS],
    written: usize,
    fixup_count: usize,
    relocation_count: usize,
    data_relocation_count: usize,
    symbol_relocation_count: usize,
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
            frame_labels: [None; STEPS],
            falls_through: true,
            fixups: [Fixup::EMPTY; STEPS],
            relocations: [Relocation::EMPTY; STEPS],
            data_relocations: [DataRelocation::EMPTY; STEPS],
            symbol_relocations: [SymbolRelocation::EMPTY; STEPS],
            opened: [Opened::EMPTY; STEPS],
            packet_records: [None; STEPS],
            packet_count: 0,
            private_spills: [None; STEPS],
            private_restores: [None; STEPS],
            linear: [],
            registers: [0; REGISTERS],
            written: 0,
            fixup_count: 0,
            relocation_count: 0,
            data_relocation_count: 0,
            symbol_relocation_count: 0,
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

    /// Answers every linked-data address whose map value a loader still owes.
    ///
    /// Sites are sorted by slot and no two overlap: emission appends them in
    /// slot order, [`BpfMachine::bind_data`] places each resolved site where
    /// its slot belongs, and each site owns the two slots its wide constant
    /// takes.
    #[inline]
    pub fn data_relocations(&self) -> &[DataRelocation] {
        self.data_relocations
            .get(..self.data_relocation_count)
            .unwrap_or_default()
    }

    /// Answers every data-object address whose placement a binder still owes.
    ///
    /// Sites appear in emission order. The list must be empty by the time
    /// the arena reaches a loader: [`BpfMachine::bind_data`] moves each site
    /// into [`BpfMachine::data_relocations`] once the linker says where its
    /// object begins, and a site still here is the address of an object
    /// nobody placed.
    #[inline]
    pub fn symbol_relocations(&self) -> &[SymbolRelocation] {
        self.symbol_relocations
            .get(..self.symbol_relocation_count)
            .unwrap_or_default()
    }

    /// Hears where one numbered data object begins and resolves its sites.
    ///
    /// Every symbolic site naming `binding.target_index` becomes a
    /// [`DataRelocation`] whose byte is the object's beginning plus the
    /// site's own offset, placed in slot order among the sites already
    /// resolved, and leaves the symbolic list. Sites naming other objects
    /// stay. The answer is how many sites this call resolved, which is zero
    /// for an object no emitted row named.
    ///
    /// # The consumption contract
    ///
    /// A loader consumes [`BpfMachine::data_relocations`] alone and patches
    /// the linked allocation's map-value pointer into each named pair. Only
    /// the linker that laid the image's data objects out in that allocation
    /// knows the number this call needs, so it calls once per object index
    /// appearing in [`BpfMachine::symbol_relocations`], after every record
    /// is closed and before the arena reaches a loader. A symbolic site
    /// still in the list at load time is the address of an object nobody
    /// placed, and the program is refused rather than loaded with a zero
    /// where a pointer belongs.
    ///
    /// A refusal resolves nothing: capacity and every bound byte are judged
    /// before the first site moves.
    pub fn bind_data(&mut self, binding: DataBinding) -> Result<usize> {
        let mut bound = 0_usize;
        for site in self
            .symbol_relocations
            .get(..self.symbol_relocation_count)
            .unwrap_or_default()
        {
            if site.target_index != binding.target_index {
                continue;
            }
            binding
                .base_offset
                .checked_add(site.target_offset)
                .ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        OutOfMemory,
                        "the bound byte of data object {} exceeds u32",
                        binding.target_index
                    )
                })?;
            bound += 1;
        }
        if bound == 0 {
            return Ok(0);
        }
        let resolved_count = self
            .data_relocation_count
            .checked_add(bound)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "linked-data relocation count overflow"
                )
            })?;
        if resolved_count > STEPS {
            bail!(OutOfMemory, "the eBPF linked-data relocation arena is full")
        }
        let mut kept = 0_usize;
        for index in 0..self.symbol_relocation_count {
            let Some(site) = self.symbol_relocations.get(index).copied() else {
                break;
            };
            if site.target_index != binding.target_index {
                if let Some(slot) = self.symbol_relocations.get_mut(kept) {
                    *slot = site;
                }
                kept += 1;
                continue;
            }
            // Judged above, before anything moved.
            let data_offset =
                binding.base_offset.wrapping_add(site.target_offset);
            let position = self
                .data_relocations
                .get(..self.data_relocation_count)
                .unwrap_or_default()
                .iter()
                .position(|resolved| site.at < resolved.at)
                .unwrap_or(self.data_relocation_count);
            self.data_relocations.copy_within(
                position..self.data_relocation_count,
                position + 1,
            );
            if let Some(slot) = self.data_relocations.get_mut(position) {
                *slot = DataRelocation {
                    at: site.at,
                    data_offset,
                };
            }
            self.data_relocation_count += 1;
        }
        self.symbol_relocation_count = kept;
        Ok(bound)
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
        self.packet_count = 0;
        self.private_spills = [None; STEPS];
        self.private_restores = [None; STEPS];
        self.fixup_count = 0;
        self.relocation_count = 0;
        self.data_relocation_count = 0;
        self.symbol_relocation_count = 0;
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
    /// spelling eBPF forced (a comparison that is a branch-and-move run, a
    /// wide constant that is two slots) is chosen once and not twice.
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
        assembler.register_assignment = crate::abi::REGISTERS;
        assembler.frame_bytes = self.frame_bytes;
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
        let frame =
            self.frame_labels.get_mut(step.to_usize()).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "a frame landing exceeds the step arena"
                )
            })?;
        if frame.is_some_and(|bytes| bytes != self.frame_bytes) {
            bail!(
                InvalidInput,
                "a branch joins incompatible stack frame extents"
            )
        }
        *frame = Some(self.frame_bytes);
        self.falls_through &= self
            .code
            .get(at.to_usize())
            .is_none_or(|instruction| instruction.opcode != 0x05);
        let Some(slot) = self.fixups.get_mut(self.fixup_count) else {
            bail!(OutOfMemory, "this machine holds no further transfer")
        };
        *slot = Fixup { at, step };
        self.fixup_count += 1;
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
            held_registers: ::core::num::NonZeroU32::new(
                REGISTERS.min(usize::from(FRAME_POINTER - 1)) as u32,
            ),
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
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "this machine emits eBPF and serves no host call"
        )
    }
}

impl<const REGISTERS: usize, const STEPS: usize> Emitter
    for BpfMachine<REGISTERS, STEPS>
{
    type Emit = Selected;

    const REGISTERS: usize = REGISTERS;

    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { into, opcode } = selecting;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for one PolyASM instruction"
            )
        };
        // An operator row is selected as the call it executes: this
        // machine has no engines for the operators, so it enters the body.
        *slot = match &::polyasm_format::operator::as_call(opcode) {
            OpCode::XSpill64(operands) => Selected {
                operation: u32::from(Opcode::XSpill64.tag()),
                registers: [operands.value.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: Some(operands.slot),
            },
            OpCode::XRestore64(operands) => Selected {
                operation: u32::from(Opcode::XRestore64.tag()),
                registers: [operands.answer.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: Some(operands.slot),
            },
            OpCode::PacketDataLoad8Abs(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad8Abs.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketDataLoad8Ind(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad8Ind.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    operands.offset.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketDataLoad16BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad16BeAbs.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketDataLoad16BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad16BeInd.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    operands.offset.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketDataLoad32BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad32BeAbs.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketDataLoad32BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad32BeInd.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    operands.offset.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketMacLoad8Abs(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad8Abs.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketMacLoad8Ind(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad8Ind.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    operands.offset.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketMacLoad16BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad16BeAbs.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketMacLoad16BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad16BeInd.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    operands.offset.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketMacLoad32BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad32BeAbs.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketMacLoad32BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad32BeInd.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    operands.offset.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketNetworkLoad8Abs(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad8Abs.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketNetworkLoad8Ind(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad8Ind.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    operands.offset.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketNetworkLoad16BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad16BeAbs.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketNetworkLoad16BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad16BeInd.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    operands.offset.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketNetworkLoad32BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad32BeAbs.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketNetworkLoad32BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad32BeInd.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    operands.offset.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketDataStart(operands) => Selected {
                operation: u32::from(Opcode::PacketDataStart.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketDataEnd(operands) => Selected {
                operation: u32::from(Opcode::PacketDataEnd.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.context.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PacketDataRange(operands) => Selected {
                operation: u32::from(Opcode::PacketDataRange.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.start.register.number(),
                    operands.end.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.length,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Nop(_operands) => Selected {
                operation: u32::from(Opcode::Nop.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Ret(_operands) => Selected {
                operation: u32::from(Opcode::Ret.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Call(operands) => Selected {
                operation: u32::from(Opcode::Call.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: Some(operands.record),
                pc: 0,
                private_slot: None,
            },
            OpCode::Call1(operands) => Selected {
                operation: u32::from(Opcode::Call1.tag()),
                registers: [
                    operands.argument0.register.number(),
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: Some(operands.record),
                pc: 0,
                private_slot: None,
            },
            OpCode::Call2(operands) => Selected {
                operation: u32::from(Opcode::Call2.tag()),
                registers: [
                    operands.argument0.register.number(),
                    operands.argument1.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: Some(operands.record),
                pc: 0,
                private_slot: None,
            },
            OpCode::Call3(operands) => Selected {
                operation: u32::from(Opcode::Call3.tag()),
                registers: [
                    operands.argument0.register.number(),
                    operands.argument1.register.number(),
                    operands.argument2.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: Some(operands.record),
                pc: 0,
                private_slot: None,
            },
            OpCode::Call4(operands) => Selected {
                operation: u32::from(Opcode::Call4.tag()),
                registers: [
                    operands.argument0.register.number(),
                    operands.argument1.register.number(),
                    operands.argument2.register.number(),
                    operands.argument3.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: Some(operands.record),
                pc: 0,
                private_slot: None,
            },
            OpCode::CallIndirect(operands) => Selected {
                operation: u32::from(Opcode::CallIndirect.tag()),
                registers: [operands.target.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Jump(operands) => Selected {
                operation: u32::from(Opcode::Jump.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIf(operands) => Selected {
                operation: u32::from(Opcode::BrIf.tag()),
                registers: [
                    operands.condition.register.number(),
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfNot(operands) => Selected {
                operation: u32::from(Opcode::BrIfNot.tag()),
                registers: [
                    operands.condition.register.number(),
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXeq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXneq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslt32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslteq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXult32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXulteq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXeq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXneq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslt64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslteq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXult64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXulteq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXeq32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXeq32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXneq32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXneq32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslt32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslt32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgt32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgt32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslteq32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslteq32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgteq32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgteq32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXult32U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult32U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXult32U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXulteq32U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq32U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXulteq32U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugt32U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt32U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugt32U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugteq32U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq32U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugteq32U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXeq64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXeq64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXneq64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXneq64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslt64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslt64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgt64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgt64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslteq64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXslteq64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgteq64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgteq64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXult64U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult64U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXult64U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXulteq64U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq64U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXulteq64U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugt64U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt64U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugt64U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugteq64U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq64U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugteq64U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrTable32(operands) => Selected {
                operation: u32::from(Opcode::BrTable32.tag()),
                registers: [operands.index.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmov(operands) => Selected {
                operation: u32::from(Opcode::Xmov.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xzero(operands) => Selected {
                operation: u32::from(Opcode::Xzero.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xone(operands) => Selected {
                operation: u32::from(Opcode::Xone.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xconst8(operands) => Selected {
                operation: u32::from(Opcode::Xconst8.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xconst16(operands) => Selected {
                operation: u32::from(Opcode::Xconst16.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xconst32(operands) => Selected {
                operation: u32::from(Opcode::Xconst32.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xconst64(operands) => Selected {
                operation: u32::from(Opcode::Xconst64.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xadd32(operands) => Selected {
                operation: u32::from(Opcode::Xadd32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xadd32U8(operands) => Selected {
                operation: u32::from(Opcode::Xadd32U8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xadd32U32(operands) => Selected {
                operation: u32::from(Opcode::Xadd32U32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xadd64(operands) => Selected {
                operation: u32::from(Opcode::Xadd64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xadd64U8(operands) => Selected {
                operation: u32::from(Opcode::Xadd64U8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xadd64U32(operands) => Selected {
                operation: u32::from(Opcode::Xadd64U32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmadd32(operands) => Selected {
                operation: u32::from(Opcode::Xmadd32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    operands.addend.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmadd64(operands) => Selected {
                operation: u32::from(Opcode::Xmadd64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    operands.addend.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsub32(operands) => Selected {
                operation: u32::from(Opcode::Xsub32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsub32U8(operands) => Selected {
                operation: u32::from(Opcode::Xsub32U8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsub32U32(operands) => Selected {
                operation: u32::from(Opcode::Xsub32U32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsub64(operands) => Selected {
                operation: u32::from(Opcode::Xsub64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsub64U8(operands) => Selected {
                operation: u32::from(Opcode::Xsub64U8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsub64U32(operands) => Selected {
                operation: u32::from(Opcode::Xsub64U32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XMul32(operands) => Selected {
                operation: u32::from(Opcode::XMul32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmul32S8(operands) => Selected {
                operation: u32::from(Opcode::Xmul32S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmul32S32(operands) => Selected {
                operation: u32::from(Opcode::Xmul32S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XMul64(operands) => Selected {
                operation: u32::from(Opcode::XMul64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmul64S8(operands) => Selected {
                operation: u32::from(Opcode::Xmul64S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmul64S32(operands) => Selected {
                operation: u32::from(Opcode::Xmul64S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xctz32(operands) => Selected {
                operation: u32::from(Opcode::Xctz32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xctz64(operands) => Selected {
                operation: u32::from(Opcode::Xctz64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xclz32(operands) => Selected {
                operation: u32::from(Opcode::Xclz32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xclz64(operands) => Selected {
                operation: u32::from(Opcode::Xclz64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xpopcnt32(operands) => Selected {
                operation: u32::from(Opcode::Xpopcnt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xpopcnt64(operands) => Selected {
                operation: u32::from(Opcode::Xpopcnt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xrotl32(operands) => Selected {
                operation: u32::from(Opcode::Xrotl32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xrotl64(operands) => Selected {
                operation: u32::from(Opcode::Xrotl64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xrotr32(operands) => Selected {
                operation: u32::from(Opcode::Xrotr32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xrotr64(operands) => Selected {
                operation: u32::from(Opcode::Xrotr64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshl32(operands) => Selected {
                operation: u32::from(Opcode::Xshl32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshr32S(operands) => Selected {
                operation: u32::from(Opcode::Xshr32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshr32U(operands) => Selected {
                operation: u32::from(Opcode::Xshr32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshl64(operands) => Selected {
                operation: u32::from(Opcode::Xshl64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshr64S(operands) => Selected {
                operation: u32::from(Opcode::Xshr64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshr64U(operands) => Selected {
                operation: u32::from(Opcode::Xshr64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshl32U6(operands) => Selected {
                operation: u32::from(Opcode::Xshl32U6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshr32SU6(operands) => Selected {
                operation: u32::from(Opcode::Xshr32SU6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshr32UU6(operands) => Selected {
                operation: u32::from(Opcode::Xshr32UU6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshl64U6(operands) => Selected {
                operation: u32::from(Opcode::Xshl64U6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshr64SU6(operands) => Selected {
                operation: u32::from(Opcode::Xshr64SU6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xshr64UU6(operands) => Selected {
                operation: u32::from(Opcode::Xshr64UU6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xneg32(operands) => Selected {
                operation: u32::from(Opcode::Xneg32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xneg64(operands) => Selected {
                operation: u32::from(Opcode::Xneg64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xeq64(operands) => Selected {
                operation: u32::from(Opcode::Xeq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xneq64(operands) => Selected {
                operation: u32::from(Opcode::Xneq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xslt64(operands) => Selected {
                operation: u32::from(Opcode::Xslt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xslteq64(operands) => Selected {
                operation: u32::from(Opcode::Xslteq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xult64(operands) => Selected {
                operation: u32::from(Opcode::Xult64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xulteq64(operands) => Selected {
                operation: u32::from(Opcode::Xulteq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xeq32(operands) => Selected {
                operation: u32::from(Opcode::Xeq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xneq32(operands) => Selected {
                operation: u32::from(Opcode::Xneq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xslt32(operands) => Selected {
                operation: u32::from(Opcode::Xslt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xslteq32(operands) => Selected {
                operation: u32::from(Opcode::Xslteq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xult32(operands) => Selected {
                operation: u32::from(Opcode::Xult32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xulteq32(operands) => Selected {
                operation: u32::from(Opcode::Xulteq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8U32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8S32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeU32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeS32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeO32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad64LeO32(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore8O32(operands) => Selected {
                operation: u32::from(Opcode::XStore8O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore16LeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore32LeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore64LeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8U32Z(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8S32Z(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeU32Z(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeS32Z(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeZ(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad64LeZ(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore8Z(operands) => Selected {
                operation: u32::from(Opcode::XStore8Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore16LeZ(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore32LeZ(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore64LeZ(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8U32G32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8S32G32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeU32G32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeS32G32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeG32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad64LeG32(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore8G32(operands) => Selected {
                operation: u32::from(Opcode::XStore8G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore16LeG32(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore32LeG32(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore64LeG32(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8U32G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8S32G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeU32G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeS32G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeG32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeG32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad64LeG32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeG32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore8G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XStore8G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore16LeG32Bne(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeG32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore32LeG32Bne(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeG32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore64LeG32Bne(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeG32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PushFrame(_operands) => Selected {
                operation: u32::from(Opcode::PushFrame.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PopFrame(_operands) => Selected {
                operation: u32::from(Opcode::PopFrame.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PushFrameSave(operands) => Selected {
                operation: u32::from(Opcode::PushFrameSave.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands
                    .extent
                    .map(::core::num::NonZeroU32::get)
                    .unwrap_or(0),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::PopFrameRestore(operands) => Selected {
                operation: u32::from(Opcode::PopFrameRestore.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands
                    .extent
                    .map(::core::num::NonZeroU32::get)
                    .unwrap_or(0),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::StackAlloc32(operands) => Selected {
                operation: u32::from(Opcode::StackAlloc32.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.word,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::StackFree32(operands) => Selected {
                operation: u32::from(Opcode::StackFree32.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.word,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Zext8(operands) => Selected {
                operation: u32::from(Opcode::Zext8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Zext16(operands) => Selected {
                operation: u32::from(Opcode::Zext16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Zext32(operands) => Selected {
                operation: u32::from(Opcode::Zext32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Sext8(operands) => Selected {
                operation: u32::from(Opcode::Sext8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Sext16(operands) => Selected {
                operation: u32::from(Opcode::Sext16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Sext32(operands) => Selected {
                operation: u32::from(Opcode::Sext32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XAbs32(operands) => Selected {
                operation: u32::from(Opcode::XAbs32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XAbs64(operands) => Selected {
                operation: u32::from(Opcode::XAbs64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XDiv32S(operands) => Selected {
                operation: u32::from(Opcode::XDiv32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XDiv64S(operands) => Selected {
                operation: u32::from(Opcode::XDiv64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XDiv32U(operands) => Selected {
                operation: u32::from(Opcode::XDiv32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XDiv64U(operands) => Selected {
                operation: u32::from(Opcode::XDiv64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XRem32S(operands) => Selected {
                operation: u32::from(Opcode::XRem32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XRem64S(operands) => Selected {
                operation: u32::from(Opcode::XRem64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XRem32U(operands) => Selected {
                operation: u32::from(Opcode::XRem32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XRem64U(operands) => Selected {
                operation: u32::from(Opcode::XRem64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XBand32(operands) => Selected {
                operation: u32::from(Opcode::XBand32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xband32S8(operands) => Selected {
                operation: u32::from(Opcode::Xband32S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xband32S32(operands) => Selected {
                operation: u32::from(Opcode::Xband32S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XBand64(operands) => Selected {
                operation: u32::from(Opcode::XBand64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xband64S8(operands) => Selected {
                operation: u32::from(Opcode::Xband64S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xband64S32(operands) => Selected {
                operation: u32::from(Opcode::Xband64S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XBor32(operands) => Selected {
                operation: u32::from(Opcode::XBor32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xbor32S8(operands) => Selected {
                operation: u32::from(Opcode::Xbor32S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xbor32S32(operands) => Selected {
                operation: u32::from(Opcode::Xbor32S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XBor64(operands) => Selected {
                operation: u32::from(Opcode::XBor64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xbor64S8(operands) => Selected {
                operation: u32::from(Opcode::Xbor64S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xbor64S32(operands) => Selected {
                operation: u32::from(Opcode::Xbor64S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XBxor32(operands) => Selected {
                operation: u32::from(Opcode::XBxor32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xbxor32S8(operands) => Selected {
                operation: u32::from(Opcode::Xbxor32S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xbxor32S32(operands) => Selected {
                operation: u32::from(Opcode::Xbxor32S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XBxor64(operands) => Selected {
                operation: u32::from(Opcode::XBxor64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xbxor64S8(operands) => Selected {
                operation: u32::from(Opcode::Xbxor64S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xbxor64S32(operands) => Selected {
                operation: u32::from(Opcode::Xbxor64S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XBnot32(operands) => Selected {
                operation: u32::from(Opcode::XBnot32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XBnot64(operands) => Selected {
                operation: u32::from(Opcode::XBnot64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmin32U(operands) => Selected {
                operation: u32::from(Opcode::Xmin32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmin32S(operands) => Selected {
                operation: u32::from(Opcode::Xmin32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmax32U(operands) => Selected {
                operation: u32::from(Opcode::Xmax32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmax32S(operands) => Selected {
                operation: u32::from(Opcode::Xmax32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmin64U(operands) => Selected {
                operation: u32::from(Opcode::Xmin64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmin64S(operands) => Selected {
                operation: u32::from(Opcode::Xmin64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmax64U(operands) => Selected {
                operation: u32::from(Opcode::Xmax64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xmax64S(operands) => Selected {
                operation: u32::from(Opcode::Xmax64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XSelect32(operands) => Selected {
                operation: u32::from(Opcode::XSelect32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.condition.register.number(),
                    operands.if_true.register.number(),
                    operands.if_false.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XSelect64(operands) => Selected {
                operation: u32::from(Opcode::XSelect64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.condition.register.number(),
                    operands.if_true.register.number(),
                    operands.if_false.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Trap(operands) => Selected {
                operation: u32::from(Opcode::Trap.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: operands.site,
                private_slot: None,
            },
            OpCode::CallIndirectHost(operands) => Selected {
                operation: u32::from(Opcode::CallIndirectHost.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: u32::from(operands.syscall),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xpcadd(operands) => Selected {
                operation: u32::from(Opcode::Xpcadd.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.address,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XmovFp(operands) => Selected {
                operation: u32::from(Opcode::XmovFp.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XmovLr(operands) => Selected {
                operation: u32::from(Opcode::XmovLr.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Bswap16(operands) => Selected {
                operation: u32::from(Opcode::Bswap16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Bswap32(operands) => Selected {
                operation: u32::from(Opcode::Bswap32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Bswap64(operands) => Selected {
                operation: u32::from(Opcode::Bswap64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xadd32UoverflowTrap(operands) => Selected {
                operation: u32::from(Opcode::Xadd32UoverflowTrap.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xadd64UoverflowTrap(operands) => Selected {
                operation: u32::from(Opcode::Xadd64UoverflowTrap.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XMulHi64S(operands) => Selected {
                operation: u32::from(Opcode::XMulHi64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XMulHi64U(operands) => Selected {
                operation: u32::from(Opcode::XMulHi64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xbmask32(operands) => Selected {
                operation: u32::from(Opcode::Xbmask32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xbmask64(operands) => Selected {
                operation: u32::from(Opcode::Xbmask64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16BeU32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16BeU32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16BeS32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16BeS32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32BeO32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad64BeO32(operands) => Selected {
                operation: u32::from(Opcode::XLoad64BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore16BeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore16BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore32BeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore32BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore64BeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore64BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fload32BeO32(operands) => Selected {
                operation: u32::from(Opcode::Fload32BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fload64BeO32(operands) => Selected {
                operation: u32::from(Opcode::Fload64BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fstore32BeO32(operands) => Selected {
                operation: u32::from(Opcode::Fstore32BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fstore64BeO32(operands) => Selected {
                operation: u32::from(Opcode::Fstore64BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fload32LeO32(operands) => Selected {
                operation: u32::from(Opcode::Fload32LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fload64LeO32(operands) => Selected {
                operation: u32::from(Opcode::Fload64LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fstore32LeO32(operands) => Selected {
                operation: u32::from(Opcode::Fstore32LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fstore64LeO32(operands) => Selected {
                operation: u32::from(Opcode::Fstore64LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fload32LeO64(operands) => Selected {
                operation: u32::from(Opcode::Fload32LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fload64LeO64(operands) => Selected {
                operation: u32::from(Opcode::Fload64LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fstore32LeO64(operands) => Selected {
                operation: u32::from(Opcode::Fstore32LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fstore64LeO64(operands) => Selected {
                operation: u32::from(Opcode::Fstore64LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fload32LeZ(operands) => Selected {
                operation: u32::from(Opcode::Fload32LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fload64LeZ(operands) => Selected {
                operation: u32::from(Opcode::Fload64LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fstore32LeZ(operands) => Selected {
                operation: u32::from(Opcode::Fstore32LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fstore64LeZ(operands) => Selected {
                operation: u32::from(Opcode::Fstore64LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fload32LeG32(operands) => Selected {
                operation: u32::from(Opcode::Fload32LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fload64LeG32(operands) => Selected {
                operation: u32::from(Opcode::Fload64LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fstore32LeG32(operands) => Selected {
                operation: u32::from(Opcode::Fstore32LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fstore64LeG32(operands) => Selected {
                operation: u32::from(Opcode::Fstore64LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VLoad128O32(operands) => Selected {
                operation: u32::from(Opcode::VLoad128O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Vstore128LeO32(operands) => Selected {
                operation: u32::from(Opcode::Vstore128LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VLoad128Z(operands) => Selected {
                operation: u32::from(Opcode::VLoad128Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Vstore128LeZ(operands) => Selected {
                operation: u32::from(Opcode::Vstore128LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VLoad128G32(operands) => Selected {
                operation: u32::from(Opcode::VLoad128G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Vstore128LeG32(operands) => Selected {
                operation: u32::from(Opcode::Vstore128LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fmov(operands) => Selected {
                operation: u32::from(Opcode::Fmov.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Vmov(operands) => Selected {
                operation: u32::from(Opcode::Vmov.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BitcastIntFromFloat32(operands) => Selected {
                operation: u32::from(Opcode::BitcastIntFromFloat32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BitcastIntFromFloat64(operands) => Selected {
                operation: u32::from(Opcode::BitcastIntFromFloat64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BitcastFloatFromInt32(operands) => Selected {
                operation: u32::from(Opcode::BitcastFloatFromInt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BitcastFloatFromInt64(operands) => Selected {
                operation: u32::from(Opcode::BitcastFloatFromInt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::FConst32(operands) => Selected {
                operation: u32::from(Opcode::FConst32.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.value),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::FConst64(operands) => Selected {
                operation: u32::from(Opcode::FConst64.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Feq32(operands) => Selected {
                operation: u32::from(Opcode::Feq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fneq32(operands) => Selected {
                operation: u32::from(Opcode::Fneq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Flt32(operands) => Selected {
                operation: u32::from(Opcode::Flt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Flteq32(operands) => Selected {
                operation: u32::from(Opcode::Flteq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Feq64(operands) => Selected {
                operation: u32::from(Opcode::Feq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fneq64(operands) => Selected {
                operation: u32::from(Opcode::Fneq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Flt64(operands) => Selected {
                operation: u32::from(Opcode::Flt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Flteq64(operands) => Selected {
                operation: u32::from(Opcode::Flteq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::FSelect32(operands) => Selected {
                operation: u32::from(Opcode::FSelect32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.condition.register.number(),
                    operands.if_true.register.number(),
                    operands.if_false.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::FSelect64(operands) => Selected {
                operation: u32::from(Opcode::FSelect64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.condition.register.number(),
                    operands.if_true.register.number(),
                    operands.if_false.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F32FromF64(operands) => Selected {
                operation: u32::from(Opcode::F32FromF64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F64FromF32(operands) => Selected {
                operation: u32::from(Opcode::F64FromF32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F32FromX32S(operands) => Selected {
                operation: u32::from(Opcode::F32FromX32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F32FromX32U(operands) => Selected {
                operation: u32::from(Opcode::F32FromX32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F32FromX64S(operands) => Selected {
                operation: u32::from(Opcode::F32FromX64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F32FromX64U(operands) => Selected {
                operation: u32::from(Opcode::F32FromX64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F64FromX32S(operands) => Selected {
                operation: u32::from(Opcode::F64FromX32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F64FromX32U(operands) => Selected {
                operation: u32::from(Opcode::F64FromX32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F64FromX64S(operands) => Selected {
                operation: u32::from(Opcode::F64FromX64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F64FromX64U(operands) => Selected {
                operation: u32::from(Opcode::F64FromX64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X32FromF32S(operands) => Selected {
                operation: u32::from(Opcode::X32FromF32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X32FromF32U(operands) => Selected {
                operation: u32::from(Opcode::X32FromF32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X32FromF64S(operands) => Selected {
                operation: u32::from(Opcode::X32FromF64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X32FromF64U(operands) => Selected {
                operation: u32::from(Opcode::X32FromF64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X64FromF32S(operands) => Selected {
                operation: u32::from(Opcode::X64FromF32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X64FromF32U(operands) => Selected {
                operation: u32::from(Opcode::X64FromF32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X64FromF64S(operands) => Selected {
                operation: u32::from(Opcode::X64FromF64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X64FromF64U(operands) => Selected {
                operation: u32::from(Opcode::X64FromF64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X32FromF32SSat(operands) => Selected {
                operation: u32::from(Opcode::X32FromF32SSat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X32FromF32USat(operands) => Selected {
                operation: u32::from(Opcode::X32FromF32USat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X32FromF64SSat(operands) => Selected {
                operation: u32::from(Opcode::X32FromF64SSat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X32FromF64USat(operands) => Selected {
                operation: u32::from(Opcode::X32FromF64USat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X64FromF32SSat(operands) => Selected {
                operation: u32::from(Opcode::X64FromF32SSat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X64FromF32USat(operands) => Selected {
                operation: u32::from(Opcode::X64FromF32USat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X64FromF64SSat(operands) => Selected {
                operation: u32::from(Opcode::X64FromF64SSat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::X64FromF64USat(operands) => Selected {
                operation: u32::from(Opcode::X64FromF64USat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::FCopySign32(operands) => Selected {
                operation: u32::from(Opcode::FCopySign32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::FCopySign64(operands) => Selected {
                operation: u32::from(Opcode::FCopySign64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fadd32(operands) => Selected {
                operation: u32::from(Opcode::Fadd32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fsub32(operands) => Selected {
                operation: u32::from(Opcode::Fsub32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fmul32(operands) => Selected {
                operation: u32::from(Opcode::Fmul32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fdiv32(operands) => Selected {
                operation: u32::from(Opcode::Fdiv32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fmaximum32(operands) => Selected {
                operation: u32::from(Opcode::Fmaximum32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fminimum32(operands) => Selected {
                operation: u32::from(Opcode::Fminimum32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Ftrunc32(operands) => Selected {
                operation: u32::from(Opcode::Ftrunc32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Ffloor32(operands) => Selected {
                operation: u32::from(Opcode::Ffloor32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fceil32(operands) => Selected {
                operation: u32::from(Opcode::Fceil32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fnearest32(operands) => Selected {
                operation: u32::from(Opcode::Fnearest32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fsqrt32(operands) => Selected {
                operation: u32::from(Opcode::Fsqrt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fexp32(operands) => Selected {
                operation: u32::from(Opcode::Fexp32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fexp64(operands) => Selected {
                operation: u32::from(Opcode::Fexp64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Flog32(operands) => Selected {
                operation: u32::from(Opcode::Flog32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Flog64(operands) => Selected {
                operation: u32::from(Opcode::Flog64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fsin32(operands) => Selected {
                operation: u32::from(Opcode::Fsin32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fsin64(operands) => Selected {
                operation: u32::from(Opcode::Fsin64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fcos32(operands) => Selected {
                operation: u32::from(Opcode::Fcos32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fcos64(operands) => Selected {
                operation: u32::from(Opcode::Fcos64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Ftanh32(operands) => Selected {
                operation: u32::from(Opcode::Ftanh32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Ftanh64(operands) => Selected {
                operation: u32::from(Opcode::Ftanh64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Ferf32(operands) => Selected {
                operation: u32::from(Opcode::Ferf32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Ferf64(operands) => Selected {
                operation: u32::from(Opcode::Ferf64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fround32(operands) => Selected {
                operation: u32::from(Opcode::Fround32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fround64(operands) => Selected {
                operation: u32::from(Opcode::Fround64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fpow32(operands) => Selected {
                operation: u32::from(Opcode::Fpow32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fpow64(operands) => Selected {
                operation: u32::from(Opcode::Fpow64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F32FromF16(operands) => Selected {
                operation: u32::from(Opcode::F32FromF16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F32FromBf16(operands) => Selected {
                operation: u32::from(Opcode::F32FromBf16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F32FromF8E4m3(operands) => Selected {
                operation: u32::from(Opcode::F32FromF8E4m3.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F32FromF8E5m2(operands) => Selected {
                operation: u32::from(Opcode::F32FromF8E5m2.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F16FromF32(operands) => Selected {
                operation: u32::from(Opcode::F16FromF32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Bf16FromF32(operands) => Selected {
                operation: u32::from(Opcode::Bf16FromF32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F8E4m3FromF32(operands) => Selected {
                operation: u32::from(Opcode::F8E4m3FromF32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::F8E5m2FromF32(operands) => Selected {
                operation: u32::from(Opcode::F8E5m2FromF32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fneg32(operands) => Selected {
                operation: u32::from(Opcode::Fneg32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fabs32(operands) => Selected {
                operation: u32::from(Opcode::Fabs32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fadd64(operands) => Selected {
                operation: u32::from(Opcode::Fadd64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fsub64(operands) => Selected {
                operation: u32::from(Opcode::Fsub64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fmul64(operands) => Selected {
                operation: u32::from(Opcode::Fmul64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fdiv64(operands) => Selected {
                operation: u32::from(Opcode::Fdiv64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fmaximum64(operands) => Selected {
                operation: u32::from(Opcode::Fmaximum64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fminimum64(operands) => Selected {
                operation: u32::from(Opcode::Fminimum64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Ftrunc64(operands) => Selected {
                operation: u32::from(Opcode::Ftrunc64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Ffloor64(operands) => Selected {
                operation: u32::from(Opcode::Ffloor64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fceil64(operands) => Selected {
                operation: u32::from(Opcode::Fceil64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fnearest64(operands) => Selected {
                operation: u32::from(Opcode::Fnearest64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fsqrt64(operands) => Selected {
                operation: u32::from(Opcode::Fsqrt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fneg64(operands) => Selected {
                operation: u32::from(Opcode::Fneg64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Fabs64(operands) => Selected {
                operation: u32::from(Opcode::Fabs64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Vconst128(operands) => Selected {
                operation: u32::from(Opcode::Vconst128.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VLoad8x8SZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad8x8SZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VLoad8x8UZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad8x8UZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VLoad16x4LeSZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad16x4LeSZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VLoad16x4LeUZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad16x4LeUZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VLoad32x2LeSZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad32x2LeSZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VLoad32x2LeUZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad32x2LeUZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XExtractV8x16(operands) => Selected {
                operation: u32::from(Opcode::XExtractV8x16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XExtractV16x8(operands) => Selected {
                operation: u32::from(Opcode::XExtractV16x8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XExtractV32x4(operands) => Selected {
                operation: u32::from(Opcode::XExtractV32x4.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XExtractV64x2(operands) => Selected {
                operation: u32::from(Opcode::XExtractV64x2.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::FExtractV32x4(operands) => Selected {
                operation: u32::from(Opcode::FExtractV32x4.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::FExtractV64x2(operands) => Selected {
                operation: u32::from(Opcode::FExtractV64x2.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VInsertX8(operands) => Selected {
                operation: u32::from(Opcode::VInsertX8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VInsertX16(operands) => Selected {
                operation: u32::from(Opcode::VInsertX16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VInsertX32(operands) => Selected {
                operation: u32::from(Opcode::VInsertX32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VInsertX64(operands) => Selected {
                operation: u32::from(Opcode::VInsertX64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VInsertF32(operands) => Selected {
                operation: u32::from(Opcode::VInsertF32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VInsertF64(operands) => Selected {
                operation: u32::from(Opcode::VInsertF64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VShuffle(operands) => Selected {
                operation: u32::from(Opcode::VShuffle.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xadd128(operands) => Selected {
                operation: u32::from(Opcode::Xadd128.tag()),
                registers: [
                    operands.into_low.register.number(),
                    operands.into_high.register.number(),
                    operands.lhs_low.register.number(),
                    operands.lhs_high.register.number(),
                    operands.rhs_low.register.number(),
                    operands.rhs_high.register.number(),
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsub128(operands) => Selected {
                operation: u32::from(Opcode::Xsub128.tag()),
                registers: [
                    operands.into_low.register.number(),
                    operands.into_high.register.number(),
                    operands.lhs_low.register.number(),
                    operands.lhs_high.register.number(),
                    operands.rhs_low.register.number(),
                    operands.rhs_high.register.number(),
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xwidemul64S(operands) => Selected {
                operation: u32::from(Opcode::Xwidemul64S.tag()),
                registers: [
                    operands.into_low.register.number(),
                    operands.into_high.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xwidemul64U(operands) => Selected {
                operation: u32::from(Opcode::Xwidemul64U.tag()),
                registers: [
                    operands.into_low.register.number(),
                    operands.into_high.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicLoadI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicLoadI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicLoadI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicLoadI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicLoadI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicLoadI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicLoadI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicStoreI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI8.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicStoreI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI16Little.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicStoreI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI16Big.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicStoreI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI32Little.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicStoreI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI32Big.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicStoreI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI64Little.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicStoreI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI64Big.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicCompareAndSwapI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicCompareAndSwapI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicCompareAndSwapI16Little(operands) => Selected {
                operation: u32::from(
                    Opcode::AtomicCompareAndSwapI16Little.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicCompareAndSwapI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicCompareAndSwapI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicCompareAndSwapI32Little(operands) => Selected {
                operation: u32::from(
                    Opcode::AtomicCompareAndSwapI32Little.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicCompareAndSwapI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicCompareAndSwapI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicCompareAndSwapI64Little(operands) => Selected {
                operation: u32::from(
                    Opcode::AtomicCompareAndSwapI64Little.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicCompareAndSwapI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicCompareAndSwapI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAddI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAddI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAddI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAddI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAddI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAddI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAddI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSubI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSubI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSubI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSubI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSubI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSubI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSubI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAndI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAndI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAndI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAndI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAndI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAndI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicAndI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicNandI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicNandI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicNandI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicNandI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicNandI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicNandI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicNandI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicOrI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicOrI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicOrI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicOrI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicOrI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicOrI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicOrI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicXorI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicXorI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicXorI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicXorI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicXorI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicXorI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicXorI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicExchangeI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicExchangeI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicExchangeI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicExchangeI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicExchangeI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicExchangeI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicExchangeI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMinI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMinI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMinI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMinI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMinI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMinI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMinI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMaxI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMaxI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMaxI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMaxI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMaxI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMaxI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicSignedMaxI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMinI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMinI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMinI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMinI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMinI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMinI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMinI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMaxI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMaxI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMaxI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMaxI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMaxI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMaxI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicUnsignedMaxI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::AtomicFence(_operands) => Selected {
                operation: u32::from(Opcode::AtomicFence.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorSplat8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorSplat8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorLoadX128(operands) => Selected {
                operation: u32::from(Opcode::VectorLoadX128.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorStoreX128(operands) => Selected {
                operation: u32::from(Opcode::VectorStoreX128.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorCompareEq8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareEq8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorAndX128(operands) => Selected {
                operation: u32::from(Opcode::VectorAndX128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorOrX128(operands) => Selected {
                operation: u32::from(Opcode::VectorOrX128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorBitmask8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorBitmask8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorSwizzle8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorSwizzle8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShiftLeft8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftLeft8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShiftRightUnsigned8X128(operands) => Selected {
                operation: u32::from(
                    Opcode::VectorShiftRightUnsigned8X128.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShiftRightSigned8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftRightSigned8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShuffle8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorShuffle8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorCompareSlt8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareSlt8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorCompareSlteq8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareSlteq8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorCompareUlt8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareUlt8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorCompareUlteq8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareUlteq8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorSplat8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorSplat8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorLoadX256(operands) => Selected {
                operation: u32::from(Opcode::VectorLoadX256.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorStoreX256(operands) => Selected {
                operation: u32::from(Opcode::VectorStoreX256.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorCompareEq8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareEq8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorAndX256(operands) => Selected {
                operation: u32::from(Opcode::VectorAndX256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorOrX256(operands) => Selected {
                operation: u32::from(Opcode::VectorOrX256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorBitmask8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorBitmask8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorSwizzle8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorSwizzle8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShiftLeft8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftLeft8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShiftRightUnsigned8X256(operands) => Selected {
                operation: u32::from(
                    Opcode::VectorShiftRightUnsigned8X256.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShiftRightSigned8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftRightSigned8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShuffle8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorShuffle8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorSplat8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorSplat8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorLoadX512(operands) => Selected {
                operation: u32::from(Opcode::VectorLoadX512.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorStoreX512(operands) => Selected {
                operation: u32::from(Opcode::VectorStoreX512.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorCompareEq8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareEq8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorAndX512(operands) => Selected {
                operation: u32::from(Opcode::VectorAndX512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorOrX512(operands) => Selected {
                operation: u32::from(Opcode::VectorOrX512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorBitmask8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorBitmask8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorSwizzle8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorSwizzle8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShiftLeft8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftLeft8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShiftRightUnsigned8X512(operands) => Selected {
                operation: u32::from(
                    Opcode::VectorShiftRightUnsigned8X512.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShiftRightSigned8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftRightSigned8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorShuffle8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorShuffle8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8U32O64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8S32O64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeU32O64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeS32O64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeO64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad64LeO64(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore8O64(operands) => Selected {
                operation: u32::from(Opcode::XStore8O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore16LeO64(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore32LeO64(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore64LeO64(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8U32G64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8S32G64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeU32G64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeS32G64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeG64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeG64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad64LeG64(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeG64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore8G64(operands) => Selected {
                operation: u32::from(Opcode::XStore8G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore16LeG64(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeG64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore32LeG64(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeG64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore64LeG64(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeG64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeS64O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeS64Z(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeS64G32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeS64G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeS64O64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeS64G64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32BeS64O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32BeS64O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::VectorXorX128(operands) => Selected {
                operation: u32::from(Opcode::VectorXorX128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8U32X32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8S32X32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeU32X32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeS32X32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeX32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeX32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad64LeX32(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeX32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeS64X32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore8X32(operands) => Selected {
                operation: u32::from(Opcode::XStore8X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore16LeX32(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeX32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore32LeX32(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeX32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore64LeX32(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeX32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8U32X64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad8S32X64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeU32X64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad16LeS32X64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeX64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeX64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad64LeX64(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeX64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XLoad32LeS64X64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore8X64(operands) => Selected {
                operation: u32::from(Opcode::XStore8X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore16LeX64(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeX64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore32LeX64(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeX64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XStore64LeX64(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeX64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsgt32(operands) => Selected {
                operation: u32::from(Opcode::Xsgt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsgteq32(operands) => Selected {
                operation: u32::from(Opcode::Xsgteq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xugt32(operands) => Selected {
                operation: u32::from(Opcode::Xugt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xugteq32(operands) => Selected {
                operation: u32::from(Opcode::Xugteq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsgt64(operands) => Selected {
                operation: u32::from(Opcode::Xsgt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xsgteq64(operands) => Selected {
                operation: u32::from(Opcode::Xsgteq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xugt64(operands) => Selected {
                operation: u32::from(Opcode::Xugt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xugteq64(operands) => Selected {
                operation: u32::from(Opcode::Xugteq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgt32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgteq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugt32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugteq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgt64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXsgteq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugt64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::BrIfXugteq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::MemoryCopy(operands) => Selected {
                operation: u32::from(Opcode::MemoryCopy.tag()),
                registers: [
                    operands.destination.register.number(),
                    operands.source.register.number(),
                    operands.count.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::MemoryMove(operands) => Selected {
                operation: u32::from(Opcode::MemoryMove.tag()),
                registers: [
                    operands.destination.register.number(),
                    operands.source.register.number(),
                    operands.count.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::MemorySet(operands) => Selected {
                operation: u32::from(Opcode::MemorySet.tag()),
                registers: [
                    operands.destination.register.number(),
                    operands.fill.register.number(),
                    operands.count.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::MemoryCompare(operands) => Selected {
                operation: u32::from(Opcode::MemoryCompare.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    operands.count.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::MemoryCopy8(operands) => Selected {
                operation: u32::from(Opcode::MemoryCopy8.tag()),
                registers: [
                    operands.destination.register.number(),
                    operands.source.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::MemoryCopy64(operands) => Selected {
                operation: u32::from(Opcode::MemoryCopy64.tag()),
                registers: [
                    operands.destination.register.number(),
                    operands.source.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::DataAddress(operands) => Selected {
                operation: u32::from(Opcode::DataAddress.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.target_index,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::FunctionAddress(operands) => Selected {
                operation: u32::from(Opcode::FunctionAddress.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.target_index,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xlowbits32U6(operands) => Selected {
                operation: u32::from(Opcode::Xlowbits32U6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xlowbits64U6(operands) => Selected {
                operation: u32::from(Opcode::Xlowbits64U6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XaddBrIfXneq32I32(operands) => Selected {
                operation: u32::from(Opcode::XaddBrIfXneq32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: Some(operands.landing),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::XaddBrIfXneq64I32(operands) => Selected {
                operation: u32::from(Opcode::XaddBrIfXneq64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: Some(operands.landing),
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xacc32U32(operands) => Selected {
                operation: u32::from(Opcode::Xacc32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xacc64U32(operands) => Selected {
                operation: u32::from(Opcode::Xacc64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xand32U32(operands) => Selected {
                operation: u32::from(Opcode::Xand32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::Xand64U32(operands) => Selected {
                operation: u32::from(Opcode::Xand64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: None,
                callee: None,
                pc: 0,
                private_slot: None,
            },
            OpCode::EpipeRunHost(operands) => {
                let _ = operands;
                bail!(Unsupported, "eBPF has no ePipe host-run instruction")
            }
            OpCode::RuntimeWorkRead(operands) => {
                let _ = operands;
                bail!(Unsupported, "eBPF has no runtime work-read instruction")
            }
            OpCode::RuntimeWorkAbort(operands) => {
                let _ = operands;
                bail!(Unsupported, "eBPF has no runtime work-abort instruction")
            }
            OpCode::RuntimeWorkWake(operands) => {
                let _ = operands;
                bail!(
                    Unsupported,
                    "eBPF has no targeted runtime work-wake instruction"
                )
            }
            OpCode::RuntimeWorkWakeCurrent(operands) => {
                let _ = operands;
                bail!(
                    Unsupported,
                    "eBPF has no current runtime work-wake instruction"
                )
            }
            ::polyasm_format::operator_codes!() => bail!(
                InvalidInput,
                "an operator row reaches selection as the call it executes"
            ),
        };
        Ok(1)
    }

    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        let packet_loads = emits.iter().try_fold(false, |packet_loads, selected| {
            Ok::<_, ::wasm_direct_core::error::Error>(packet_loads || matches!(selected.opcode()?.operand_layout(),
                ::polyasm_format::executable::OperandLayout::PacketAbsolute
                    | ::polyasm_format::executable::OperandLayout::PacketIndirect
                    | ::polyasm_format::executable::OperandLayout::PacketRange
                    | ::polyasm_format::executable::OperandLayout::IntegerSpill
                    | ::polyasm_format::executable::OperandLayout::IntegerRestore))
        })?;
        if !packet_loads {
            let mut assembler =
                Assembler::new(&self.options, REGISTERS, Bytes::new(into), 0);
            assembler.register_assignment = crate::abi::REGISTERS;
            for (index, emit) in emits.iter().enumerate() {
                let distance = match emit.target {
                    Some(target) => Some(select::polyasm_distance(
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
            return Ok(assembler
                .written()
                .to_usize()
                .saturating_mul(INSTRUCTION_BYTES));
        }
        fn integer(
            encoded: u8,
        ) -> Result<
            ::polyasm_format::register::Banked<
                ::polyasm_format::bank::IntegerFile,
            >,
        > {
            Ok(::polyasm_format::register::Banked {
                register: ::polyasm_format::register::Register::named(encoded)
                    .ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            InvalidInput,
                            "packet selection names an invalid register"
                        )
                    })?,
                file: ::polyasm_format::bank::IntegerFile,
            })
        }
        let mut machine = Self::new(self.options);
        machine.open(0)?;
        for (index, emit) in emits.iter().enumerate() {
            let distance = match emit.target {
                Some(target) => Some(select::polyasm_distance(
                    &self.options,
                    REGISTERS,
                    emits,
                    index,
                    target,
                )?),
                None => None,
            };
            match emit.opcode()? {
                Opcode::XSpill64 => machine.emit(&OpCode::XSpill64(
                    ::polyasm_format::operands::XSpill64 {
                        value: integer(emit.registers[0])?,
                        slot: emit.private_slot.ok_or_else(|| {
                            ::wasm_direct_core::error::error!(
                                InvalidInput,
                                "a spill selection has no private slot"
                            )
                        })?,
                    },
                ))?,
                Opcode::XRestore64 => machine.emit(&OpCode::XRestore64(
                    ::polyasm_format::operands::XRestore64 {
                        answer: integer(emit.registers[0])?,
                        slot: emit.private_slot.ok_or_else(|| {
                            ::wasm_direct_core::error::error!(
                                InvalidInput,
                                "a restore selection has no private slot"
                            )
                        })?,
                    },
                ))?,
                Opcode::PushFrame => machine.emit(&OpCode::PushFrame(
                    ::polyasm_format::operands::PushFrame {},
                ))?,
                Opcode::PopFrame => machine.emit(&OpCode::PopFrame(
                    ::polyasm_format::operands::PopFrame {},
                ))?,
                Opcode::StackAlloc32 => machine.emit(&OpCode::StackAlloc32(
                    ::polyasm_format::operands::StackAlloc32 {
                        word: emit.auxiliary,
                    },
                ))?,
                Opcode::StackFree32 => machine.emit(&OpCode::StackFree32(
                    ::polyasm_format::operands::StackFree32 {
                        word: emit.auxiliary,
                    },
                ))?,
                Opcode::PushFrameSave => {
                    machine.emit(&OpCode::PushFrameSave(
                        ::polyasm_format::operands::PushFrameSave {
                            extent: ::core::num::NonZeroU32::new(
                                emit.auxiliary,
                            ),
                            preserved: 0,
                        },
                    ))?
                }
                Opcode::PopFrameRestore => {
                    machine.emit(&OpCode::PopFrameRestore(
                        ::polyasm_format::operands::PopFrameRestore {
                            extent: ::core::num::NonZeroU32::new(
                                emit.auxiliary,
                            ),
                            preserved: 0,
                        },
                    ))?
                }
                Opcode::PacketDataLoad8Abs => {
                    machine.emit(&OpCode::PacketDataLoad8Abs(
                        ::polyasm_format::operands::PacketDataLoad8Abs {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            displacement: emit.immediate.try_into().map_err(
                                |_| {
                                    ::wasm_direct_core::error::error!(
                                        InvalidInput,
                                        "packet displacement is not i32"
                                    )
                                },
                            )?,
                        },
                    ))?
                }
                Opcode::PacketDataLoad8Ind => {
                    machine.emit(&OpCode::PacketDataLoad8Ind(
                        ::polyasm_format::operands::PacketDataLoad8Ind {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            offset: integer(emit.registers[2])?,
                        },
                    ))?
                }
                Opcode::PacketDataLoad16BeAbs => {
                    machine.emit(&OpCode::PacketDataLoad16BeAbs(
                        ::polyasm_format::operands::PacketDataLoad16BeAbs {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            displacement: emit.immediate.try_into().map_err(
                                |_| {
                                    ::wasm_direct_core::error::error!(
                                        InvalidInput,
                                        "packet displacement is not i32"
                                    )
                                },
                            )?,
                        },
                    ))?
                }
                Opcode::PacketDataLoad16BeInd => {
                    machine.emit(&OpCode::PacketDataLoad16BeInd(
                        ::polyasm_format::operands::PacketDataLoad16BeInd {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            offset: integer(emit.registers[2])?,
                        },
                    ))?
                }
                Opcode::PacketDataLoad32BeAbs => {
                    machine.emit(&OpCode::PacketDataLoad32BeAbs(
                        ::polyasm_format::operands::PacketDataLoad32BeAbs {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            displacement: emit.immediate.try_into().map_err(
                                |_| {
                                    ::wasm_direct_core::error::error!(
                                        InvalidInput,
                                        "packet displacement is not i32"
                                    )
                                },
                            )?,
                        },
                    ))?
                }
                Opcode::PacketDataLoad32BeInd => {
                    machine.emit(&OpCode::PacketDataLoad32BeInd(
                        ::polyasm_format::operands::PacketDataLoad32BeInd {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            offset: integer(emit.registers[2])?,
                        },
                    ))?
                }
                Opcode::PacketMacLoad8Abs => {
                    machine.emit(&OpCode::PacketMacLoad8Abs(
                        ::polyasm_format::operands::PacketMacLoad8Abs {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            displacement: emit.immediate.try_into().map_err(
                                |_| {
                                    ::wasm_direct_core::error::error!(
                                        InvalidInput,
                                        "packet displacement is not i32"
                                    )
                                },
                            )?,
                        },
                    ))?
                }
                Opcode::PacketMacLoad8Ind => {
                    machine.emit(&OpCode::PacketMacLoad8Ind(
                        ::polyasm_format::operands::PacketMacLoad8Ind {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            offset: integer(emit.registers[2])?,
                        },
                    ))?
                }
                Opcode::PacketMacLoad16BeAbs => {
                    machine.emit(&OpCode::PacketMacLoad16BeAbs(
                        ::polyasm_format::operands::PacketMacLoad16BeAbs {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            displacement: emit.immediate.try_into().map_err(
                                |_| {
                                    ::wasm_direct_core::error::error!(
                                        InvalidInput,
                                        "packet displacement is not i32"
                                    )
                                },
                            )?,
                        },
                    ))?
                }
                Opcode::PacketMacLoad16BeInd => {
                    machine.emit(&OpCode::PacketMacLoad16BeInd(
                        ::polyasm_format::operands::PacketMacLoad16BeInd {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            offset: integer(emit.registers[2])?,
                        },
                    ))?
                }
                Opcode::PacketMacLoad32BeAbs => {
                    machine.emit(&OpCode::PacketMacLoad32BeAbs(
                        ::polyasm_format::operands::PacketMacLoad32BeAbs {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            displacement: emit.immediate.try_into().map_err(
                                |_| {
                                    ::wasm_direct_core::error::error!(
                                        InvalidInput,
                                        "packet displacement is not i32"
                                    )
                                },
                            )?,
                        },
                    ))?
                }
                Opcode::PacketMacLoad32BeInd => {
                    machine.emit(&OpCode::PacketMacLoad32BeInd(
                        ::polyasm_format::operands::PacketMacLoad32BeInd {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            offset: integer(emit.registers[2])?,
                        },
                    ))?
                }
                Opcode::PacketNetworkLoad8Abs => {
                    machine.emit(&OpCode::PacketNetworkLoad8Abs(
                        ::polyasm_format::operands::PacketNetworkLoad8Abs {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            displacement: emit.immediate.try_into().map_err(
                                |_| {
                                    ::wasm_direct_core::error::error!(
                                        InvalidInput,
                                        "packet displacement is not i32"
                                    )
                                },
                            )?,
                        },
                    ))?
                }
                Opcode::PacketNetworkLoad8Ind => {
                    machine.emit(&OpCode::PacketNetworkLoad8Ind(
                        ::polyasm_format::operands::PacketNetworkLoad8Ind {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            offset: integer(emit.registers[2])?,
                        },
                    ))?
                }
                Opcode::PacketNetworkLoad16BeAbs => {
                    machine.emit(&OpCode::PacketNetworkLoad16BeAbs(
                        ::polyasm_format::operands::PacketNetworkLoad16BeAbs {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            displacement: emit.immediate.try_into().map_err(
                                |_| {
                                    ::wasm_direct_core::error::error!(
                                        InvalidInput,
                                        "packet displacement is not i32"
                                    )
                                },
                            )?,
                        },
                    ))?
                }
                Opcode::PacketNetworkLoad16BeInd => {
                    machine.emit(&OpCode::PacketNetworkLoad16BeInd(
                        ::polyasm_format::operands::PacketNetworkLoad16BeInd {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            offset: integer(emit.registers[2])?,
                        },
                    ))?
                }
                Opcode::PacketNetworkLoad32BeAbs => {
                    machine.emit(&OpCode::PacketNetworkLoad32BeAbs(
                        ::polyasm_format::operands::PacketNetworkLoad32BeAbs {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            displacement: emit.immediate.try_into().map_err(
                                |_| {
                                    ::wasm_direct_core::error::error!(
                                        InvalidInput,
                                        "packet displacement is not i32"
                                    )
                                },
                            )?,
                        },
                    ))?
                }
                Opcode::PacketNetworkLoad32BeInd => {
                    machine.emit(&OpCode::PacketNetworkLoad32BeInd(
                        ::polyasm_format::operands::PacketNetworkLoad32BeInd {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                            offset: integer(emit.registers[2])?,
                        },
                    ))?
                }
                Opcode::PacketDataStart => {
                    machine.emit(&OpCode::PacketDataStart(
                        ::polyasm_format::operands::PacketDataStart {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                        },
                    ))?
                }
                Opcode::PacketDataEnd => {
                    machine.emit(&OpCode::PacketDataEnd(
                        ::polyasm_format::operands::PacketDataEnd {
                            answer: integer(emit.registers[0])?,
                            context: integer(emit.registers[1])?,
                        },
                    ))?
                }
                Opcode::PacketDataRange => {
                    machine.emit(&OpCode::PacketDataRange(
                        ::polyasm_format::operands::PacketDataRange {
                            answer: integer(emit.registers[0])?,
                            start: integer(emit.registers[1])?,
                            end: integer(emit.registers[2])?,
                            length: emit.auxiliary,
                        },
                    ))?
                }
                _ => {
                    machine.assemble(|assembler| {
                        assembler.lower(emit, distance)
                    })?;
                }
            }
        }
        let written = machine.close()?;
        let room = into.get_mut(..written).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF selection exceeds its output buffer"
            )
        })?;
        for (destination, instruction) in room
            .chunks_exact_mut(INSTRUCTION_BYTES)
            .zip(machine.instructions())
        {
            destination.copy_from_slice(&instruction.bytes());
        }
        Ok(written)
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "private storage needs an open record"
            )
        })?;
        let value = crate::packet::held(crate::packet::Holding {
            register: operands.value.register,
            registers: REGISTERS,
        })?;
        let next = self.written.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "private storage instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "private storage step count overflow"
            )
        })?;
        let instruction = self.code.get_mut(self.written).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "private storage exceeds the instruction arena"
            )
        })?;
        let slot =
            self.private_spills.get_mut(self.written).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "private storage exceeds the admission arena"
                )
            })?;
        *instruction = Insn {
            opcode: 0x7b,
            registers: Register::R10.number() | (value.number() << 4),
            offset: 0,
            immediate: 0,
        };
        *slot = Some(operands.slot);
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "private storage needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let next = self.written.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "private storage instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "private storage step count overflow"
            )
        })?;
        let instruction = self.code.get_mut(self.written).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "private storage exceeds the instruction arena"
            )
        })?;
        let slot =
            self.private_restores.get_mut(self.written).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "private storage exceeds the admission arena"
                )
            })?;
        *instruction = Insn {
            opcode: 0x79,
            registers: answer.number() | (Register::R10.number() << 4),
            offset: 0,
            immediate: 0,
        };
        *slot = Some(operands.slot);
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.stepped()
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a return needs an open record"
            )
        })?;
        let next = self.written.checked_add(2).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "return instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "return step count overflow"
            )
        })?;
        self.code
            .get_mut(self.written..next)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the eBPF return exceeds its instruction arena"
                )
            })?
            .copy_from_slice(&[
                Insn {
                    opcode: 0xbf,
                    registers: Register::R0.number()
                        | (Register::R1.number() << 4),
                    offset: 0,
                    immediate: 0,
                },
                Insn {
                    opcode: 0x95,
                    registers: 0,
                    offset: 0,
                    immediate: 0,
                },
            ]);
        self.written = next;
        self.steps = step;
        self.falls_through = false;
        Ok(())
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        let within = self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a call needs an open record"
            )
        })?;
        let next = self.written.checked_add(2).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call step count overflow"
            )
        })?;
        let at = u32::try_from(self.written + 0).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call location exceeds u32"
            )
        })?;
        let relocation = self
            .relocations
            .get_mut(self.relocation_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the eBPF call relocation arena is full"
                )
            })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF call exceeds its instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x85,
                registers: 0x10,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R1.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        *relocation = Relocation {
            at,
            record: operands.record,
            within,
        };
        self.relocation_count += 1;
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        let within = self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a call needs an open record"
            )
        })?;
        let argument0 = crate::packet::held(crate::packet::Holding {
            register: operands.argument0.register,
            registers: REGISTERS,
        })?;
        let stack_bytes = self
            .frame_bytes
            .checked_add(7)
            .map(|bytes| bytes & !7)
            .and_then(|bytes| bytes.checked_add(8))
            .filter(|bytes| *bytes <= self.options.stack_bytes.min(448))
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    Unsupported,
                    "call arguments exceed the native stack frame"
                )
            })?;
        let argument0_offset = -((stack_bytes - 0) as i16);
        let next = self.written.checked_add(4).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call step count overflow"
            )
        })?;
        let at = u32::try_from(self.written + 2).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call location exceeds u32"
            )
        })?;
        let relocation = self
            .relocations
            .get_mut(self.relocation_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the eBPF call relocation arena is full"
                )
            })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF call exceeds its instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (argument0.number() << 4),
                offset: argument0_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R1.number()
                    | (Register::R10.number() << 4),
                offset: argument0_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x85,
                registers: 0x10,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R1.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        *relocation = Relocation {
            at,
            record: operands.record,
            within,
        };
        self.relocation_count += 1;
        self.written = next;
        self.steps = step;
        self.frame_peak = self.frame_peak.max(stack_bytes);
        Ok(())
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        let within = self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a call needs an open record"
            )
        })?;
        let argument0 = crate::packet::held(crate::packet::Holding {
            register: operands.argument0.register,
            registers: REGISTERS,
        })?;
        let argument1 = crate::packet::held(crate::packet::Holding {
            register: operands.argument1.register,
            registers: REGISTERS,
        })?;
        let stack_bytes = self
            .frame_bytes
            .checked_add(7)
            .map(|bytes| bytes & !7)
            .and_then(|bytes| bytes.checked_add(16))
            .filter(|bytes| *bytes <= self.options.stack_bytes.min(448))
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    Unsupported,
                    "call arguments exceed the native stack frame"
                )
            })?;
        let argument0_offset = -((stack_bytes - 8) as i16);
        let argument1_offset = -((stack_bytes - 0) as i16);
        let next = self.written.checked_add(6).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call step count overflow"
            )
        })?;
        let at = u32::try_from(self.written + 4).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call location exceeds u32"
            )
        })?;
        let relocation = self
            .relocations
            .get_mut(self.relocation_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the eBPF call relocation arena is full"
                )
            })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF call exceeds its instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (argument0.number() << 4),
                offset: argument0_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (argument1.number() << 4),
                offset: argument1_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R1.number()
                    | (Register::R10.number() << 4),
                offset: argument0_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R2.number()
                    | (Register::R10.number() << 4),
                offset: argument1_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x85,
                registers: 0x10,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R1.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        *relocation = Relocation {
            at,
            record: operands.record,
            within,
        };
        self.relocation_count += 1;
        self.written = next;
        self.steps = step;
        self.frame_peak = self.frame_peak.max(stack_bytes);
        Ok(())
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        let within = self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a call needs an open record"
            )
        })?;
        let argument0 = crate::packet::held(crate::packet::Holding {
            register: operands.argument0.register,
            registers: REGISTERS,
        })?;
        let argument1 = crate::packet::held(crate::packet::Holding {
            register: operands.argument1.register,
            registers: REGISTERS,
        })?;
        let argument2 = crate::packet::held(crate::packet::Holding {
            register: operands.argument2.register,
            registers: REGISTERS,
        })?;
        let stack_bytes = self
            .frame_bytes
            .checked_add(7)
            .map(|bytes| bytes & !7)
            .and_then(|bytes| bytes.checked_add(24))
            .filter(|bytes| *bytes <= self.options.stack_bytes.min(448))
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    Unsupported,
                    "call arguments exceed the native stack frame"
                )
            })?;
        let argument0_offset = -((stack_bytes - 16) as i16);
        let argument1_offset = -((stack_bytes - 8) as i16);
        let argument2_offset = -((stack_bytes - 0) as i16);
        let next = self.written.checked_add(8).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call step count overflow"
            )
        })?;
        let at = u32::try_from(self.written + 6).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call location exceeds u32"
            )
        })?;
        let relocation = self
            .relocations
            .get_mut(self.relocation_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the eBPF call relocation arena is full"
                )
            })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF call exceeds its instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (argument0.number() << 4),
                offset: argument0_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (argument1.number() << 4),
                offset: argument1_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (argument2.number() << 4),
                offset: argument2_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R1.number()
                    | (Register::R10.number() << 4),
                offset: argument0_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R2.number()
                    | (Register::R10.number() << 4),
                offset: argument1_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R3.number()
                    | (Register::R10.number() << 4),
                offset: argument2_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x85,
                registers: 0x10,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R1.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        *relocation = Relocation {
            at,
            record: operands.record,
            within,
        };
        self.relocation_count += 1;
        self.written = next;
        self.steps = step;
        self.frame_peak = self.frame_peak.max(stack_bytes);
        Ok(())
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        let within = self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a call needs an open record"
            )
        })?;
        let argument0 = crate::packet::held(crate::packet::Holding {
            register: operands.argument0.register,
            registers: REGISTERS,
        })?;
        let argument1 = crate::packet::held(crate::packet::Holding {
            register: operands.argument1.register,
            registers: REGISTERS,
        })?;
        let argument2 = crate::packet::held(crate::packet::Holding {
            register: operands.argument2.register,
            registers: REGISTERS,
        })?;
        let argument3 = crate::packet::held(crate::packet::Holding {
            register: operands.argument3.register,
            registers: REGISTERS,
        })?;
        let stack_bytes = self
            .frame_bytes
            .checked_add(7)
            .map(|bytes| bytes & !7)
            .and_then(|bytes| bytes.checked_add(32))
            .filter(|bytes| *bytes <= self.options.stack_bytes.min(448))
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    Unsupported,
                    "call arguments exceed the native stack frame"
                )
            })?;
        let argument0_offset = -((stack_bytes - 24) as i16);
        let argument1_offset = -((stack_bytes - 16) as i16);
        let argument2_offset = -((stack_bytes - 8) as i16);
        let argument3_offset = -((stack_bytes - 0) as i16);
        let next = self.written.checked_add(10).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call step count overflow"
            )
        })?;
        let at = u32::try_from(self.written + 8).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "call location exceeds u32"
            )
        })?;
        let relocation = self
            .relocations
            .get_mut(self.relocation_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the eBPF call relocation arena is full"
                )
            })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF call exceeds its instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (argument0.number() << 4),
                offset: argument0_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (argument1.number() << 4),
                offset: argument1_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (argument2.number() << 4),
                offset: argument2_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (argument3.number() << 4),
                offset: argument3_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R1.number()
                    | (Register::R10.number() << 4),
                offset: argument0_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R2.number()
                    | (Register::R10.number() << 4),
                offset: argument1_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R3.number()
                    | (Register::R10.number() << 4),
                offset: argument2_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R4.number()
                    | (Register::R10.number() << 4),
                offset: argument3_offset,
                immediate: 0,
            },
            Insn {
                opcode: 0x85,
                registers: 0x10,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R1.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        *relocation = Relocation {
            at,
            record: operands.record,
            within,
        };
        self.relocation_count += 1;
        self.written = next;
        self.steps = step;
        self.frame_peak = self.frame_peak.max(stack_bytes);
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
            "eBPF has no returning indirect-call instruction"
        )
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let at =
            self.assemble(|assembler| assembler.jump(UNRESOLVED_TRANSFER))?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIf.tag()),
                operands.condition.register.number(),
                0,
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfNot.tag()),
                operands.condition.register.number(),
                0,
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXeq32.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXneq32.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslt32.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslteq32.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXult32.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXulteq32.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXeq64.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXneq64.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslt64.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslteq64.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXult64.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXulteq64.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXeq32I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXeq32I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXneq32I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXneq32I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslt32I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslt32I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgt32I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgt32I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslteq32I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslteq32I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgteq32I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgteq32I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXult32U8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXult32U32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXulteq32U8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXulteq32U32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXugt32U8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXugt32U32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXugteq32U8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXugteq32U32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXeq64I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXeq64I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXneq64I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXneq64I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslt64I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslt64I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgt64I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgt64I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslteq64I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXslteq64I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgteq64I8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i8::from_ne_bytes([operands.rhs])),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgteq64I32.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(i32::from_ne_bytes(operands.rhs.to_ne_bytes())),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXult64U8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "an unsigned immediate needs an open record"
            )
        })?;
        let lhs = crate::packet::held(crate::packet::Holding {
            register: operands.lhs.register,
            registers: REGISTERS,
        })?;
        let next = self.written.checked_add(3).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate step count overflow"
            )
        })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate exceeds the instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x18,
                registers: Register::R0.number(),
                offset: 0,
                immediate: operands.rhs.cast_signed(),
            },
            Insn {
                opcode: 0x00,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xad,
                registers: lhs.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        self.written = next;
        self.steps = step;
        let at = u32::try_from(next - 1).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned branch position exceeds u32"
            )
        })?;
        self.note(at, operands.target)?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXulteq64U8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "an unsigned immediate needs an open record"
            )
        })?;
        let lhs = crate::packet::held(crate::packet::Holding {
            register: operands.lhs.register,
            registers: REGISTERS,
        })?;
        let next = self.written.checked_add(3).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate step count overflow"
            )
        })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate exceeds the instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x18,
                registers: Register::R0.number(),
                offset: 0,
                immediate: operands.rhs.cast_signed(),
            },
            Insn {
                opcode: 0x00,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbd,
                registers: lhs.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        self.written = next;
        self.steps = step;
        let at = u32::try_from(next - 1).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned branch position exceeds u32"
            )
        })?;
        self.note(at, operands.target)?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXugt64U8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "an unsigned immediate needs an open record"
            )
        })?;
        let lhs = crate::packet::held(crate::packet::Holding {
            register: operands.lhs.register,
            registers: REGISTERS,
        })?;
        let next = self.written.checked_add(3).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate step count overflow"
            )
        })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate exceeds the instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x18,
                registers: Register::R0.number(),
                offset: 0,
                immediate: operands.rhs.cast_signed(),
            },
            Insn {
                opcode: 0x00,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x2d,
                registers: lhs.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        self.written = next;
        self.steps = step;
        let at = u32::try_from(next - 1).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned branch position exceeds u32"
            )
        })?;
        self.note(at, operands.target)?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXugteq64U8.tag()),
                operands.lhs.register.number(),
                0,
                i64::from(operands.rhs),
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "an unsigned immediate needs an open record"
            )
        })?;
        let lhs = crate::packet::held(crate::packet::Holding {
            register: operands.lhs.register,
            registers: REGISTERS,
        })?;
        let next = self.written.checked_add(3).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate step count overflow"
            )
        })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate exceeds the instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x18,
                registers: Register::R0.number(),
                offset: 0,
                immediate: operands.rhs.cast_signed(),
            },
            Insn {
                opcode: 0x00,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x3d,
                registers: lhs.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        self.written = next;
        self.steps = step;
        let at = u32::try_from(next - 1).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned branch position exceeds u32"
            )
        })?;
        self.note(at, operands.target)?;
        Ok(())
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no instruction for `BrTable32`")
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmov.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xzero.tag()),
            registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xone.tag()),
            registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xconst8.tag()),
            registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xconst16.tag()),
            registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xconst32.tag()),
            registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xconst64.tag()),
            registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xadd32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xadd32U8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xadd32U32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xadd64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xadd64U8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "an unsigned immediate needs an open record"
            )
        })?;
        let into = crate::packet::held(crate::packet::Holding {
            register: operands.into.register,
            registers: REGISTERS,
        })?;
        let from = crate::packet::held(crate::packet::Holding {
            register: operands.from.register,
            registers: REGISTERS,
        })?;
        let next = self.written.checked_add(4).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate step count overflow"
            )
        })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate exceeds the instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x18,
                registers: Register::R0.number(),
                offset: 0,
                immediate: operands.immediate.cast_signed(),
            },
            Insn {
                opcode: 0x00,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: into.number() | (from.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x0f,
                registers: into.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmadd32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                operands.addend.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmadd64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                operands.addend.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xsub32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xsub32U8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xsub32U32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xsub64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xsub64U8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "an unsigned immediate needs an open record"
            )
        })?;
        let into = crate::packet::held(crate::packet::Holding {
            register: operands.into.register,
            registers: REGISTERS,
        })?;
        let from = crate::packet::held(crate::packet::Holding {
            register: operands.from.register,
            registers: REGISTERS,
        })?;
        let next = self.written.checked_add(4).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate step count overflow"
            )
        })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate exceeds the instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x18,
                registers: Register::R0.number(),
                offset: 0,
                immediate: operands.immediate.cast_signed(),
            },
            Insn {
                opcode: 0x00,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: into.number() | (from.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x1f,
                registers: into.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XMul32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmul32S8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmul32S32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XMul64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmul64S8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmul64S32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xctz32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xctz64.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xclz32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xclz64.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xpopcnt32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xpopcnt64.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xrotl32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xrotl64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xrotr32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xrotr64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshl32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshr32S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshr32U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshl64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshr64S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshr64U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshl32U6.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                operands.by,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshr32SU6.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                operands.by,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshr32UU6.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                operands.by,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshl64U6.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                operands.by,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshr64SU6.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                operands.by,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xshr64UU6.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                operands.by,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xneg32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xneg64.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xeq64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xneq64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xslt64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xslteq64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xult64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xulteq64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xeq32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xneq32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xslt32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xslteq32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xult32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xulteq32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8U32O32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8S32O32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeU32O32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeS32O32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeO32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad64LeO32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore8O32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore16LeO32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore32LeO32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore64LeO32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8U32Z.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8S32Z.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeU32Z.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeS32Z.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeZ.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad64LeZ.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore8Z.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore16LeZ.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore32LeZ.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore64LeZ.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8U32G32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8S32G32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeU32G32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeS32G32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeG32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad64LeG32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore8G32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore16LeG32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore32LeG32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore64LeG32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8U32G32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8S32G32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeU32G32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeS32G32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeG32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad64LeG32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore8G32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore16LeG32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore32LeG32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore64LeG32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let bytes = 0;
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

    #[inline]
    fn emit_PopFrame(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let bytes = 0;
        self.frame_bytes = select::released(self.frame_bytes, bytes)?;
        self.stepped()
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        Some(operands.preserved)
            .filter(|mask| *mask == 0)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    Unsupported,
                    "Linux eBPF has no X16 through X31 saved-register bank"
                )
            })?;
        let bytes = operands
            .extent
            .map(::core::num::NonZeroU32::get)
            .unwrap_or(0);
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

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        Some(operands.preserved)
            .filter(|mask| *mask == 0)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    Unsupported,
                    "Linux eBPF has no X16 through X31 saved-register bank"
                )
            })?;
        let bytes = operands
            .extent
            .map(::core::num::NonZeroU32::get)
            .unwrap_or(0);
        self.frame_bytes = select::released(self.frame_bytes, bytes)?;
        self.stepped()
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let bytes = operands.word;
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

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let bytes = operands.word;
        self.frame_bytes = select::released(self.frame_bytes, bytes)?;
        self.stepped()
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Zext8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Zext16.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Zext32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Sext8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Sext16.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Sext32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XAbs32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XAbs64.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XDiv32S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XDiv64S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XDiv32U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XDiv64U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XRem32S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XRem64S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XRem32U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XRem64U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XBand32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xband32S8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xband32S32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XBand64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xband64S8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xband64S32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XBor32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xbor32S8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xbor32S32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XBor64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xbor64S8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xbor64S32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XBxor32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xbxor32S8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xbxor32S32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XBxor64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xbxor64S8.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xbxor64S32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XBnot32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XBnot64.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmin32U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmin32S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmax32U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmax32S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmin64U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmin64S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmax64U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xmax64S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XSelect32.tag()),
            registers: [
                operands.into.register.number(),
                operands.condition.register.number(),
                operands.if_true.register.number(),
                operands.if_false.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XSelect64.tag()),
            registers: [
                operands.into.register.number(),
                operands.condition.register.number(),
                operands.if_true.register.number(),
                operands.if_false.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.assemble(|assembler| assembler.trap(REFUSED_STATUS))?;
        self.stepped()
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a host call needs an open record"
            )
        })?;
        let next = self.written.checked_add(2).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "host call instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "host call step count overflow"
            )
        })?;
        self.code
            .get_mut(self.written..next)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the host call exceeds its instruction arena"
                )
            })?
            .copy_from_slice(&[
                Insn {
                    opcode: 0x85,
                    registers: 0,
                    offset: 0,
                    immediate: i32::from(operands.syscall),
                },
                Insn {
                    opcode: 0xbf,
                    registers: Register::R1.number()
                        | (Register::R0.number() << 4),
                    offset: 0,
                    immediate: 0,
                },
            ]);
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a linked-data address needs an open record"
            )
        })?;
        let into = crate::abi::REGISTERS
            .get(..REGISTERS)
            .and_then(|registers| {
                registers.get(usize::from(operands.into.register.number()))
            })
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the linked-data address destination has no native \
                     register"
                )
            })?;
        let next = self.written.checked_add(2).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "linked-data address instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "linked-data address step count overflow"
            )
        })?;
        let at = u32::try_from(self.written).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "linked-data address location exceeds u32"
            )
        })?;
        let relocation = self
            .data_relocations
            .get_mut(self.data_relocation_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the eBPF linked-data relocation arena is full"
                )
            })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF linked-data address exceeds its instruction arena"
            )
        })?;
        // The pair stays a zeroed scalar wide constant: opcode 0x18 with the
        // source nibble zero, offset zero, both immediates zero, and the
        // continuation empty. The address is not in the words at all because
        // the value the kernel patches in is a map-value pointer only the
        // loader owns; the byte it names travels in the relocation beside
        // this arena, and a nonzero field here is what the loader's
        // canonical-pair check refuses.
        room.copy_from_slice(&[
            Insn {
                opcode: 0x18,
                registers: into.number(),
                offset: 0,
                immediate: 0,
            },
            Insn::EMPTY,
        ]);
        *relocation = DataRelocation {
            at,
            data_offset: operands.address,
        };
        self.data_relocation_count += 1;
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.frame_pointer(operands.into.register.number())
        })?;
        self.stepped()
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XmovLr.tag()),
            registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a sixteen-bit byte reversal needs an open record"
            )
        })?;
        let into = crate::abi::REGISTERS
            .get(..REGISTERS)
            .and_then(|registers| {
                registers.get(usize::from(operands.into.register.number()))
            })
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the byte reversal destination has no native register"
                )
            })?;
        let from = crate::abi::REGISTERS
            .get(..REGISTERS)
            .and_then(|registers| {
                registers.get(usize::from(operands.from.register.number()))
            })
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the byte reversal source has no native register"
                )
            })?;
        let next = self.written.checked_add(2).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "byte reversal instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "byte reversal step count overflow"
            )
        })?;
        self.code
            .get_mut(self.written..next)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the byte reversal exceeds its instruction arena"
                )
            })?
            .copy_from_slice(&[
                Insn {
                    opcode: 0xbf,
                    registers: into.number() | (from.number() << 4),
                    offset: 0,
                    immediate: 0,
                },
                Insn {
                    opcode: [
                        0xd4 | (u8::from(crate::consts::LITTLE_ENDIAN_TARGET)
                            << 3),
                        0xd7,
                    ][usize::from(self.options.byte_swap)],
                    registers: into.number(),
                    offset: 0,
                    immediate: 16,
                },
            ]);
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Bswap32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Bswap64.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xadd32UoverflowTrap.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xadd64UoverflowTrap.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XMulHi64S.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XMulHi64U.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xbmask32.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xbmask64.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16BeU32O32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16BeS32O32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32BeO32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad64BeO32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore16BeO32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore32BeO32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore64BeO32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload32BeO32`"
        )
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload64BeO32`"
        )
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore32BeO32`"
        )
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore64BeO32`"
        )
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload32LeO32`"
        )
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload64LeO32`"
        )
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore32LeO32`"
        )
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore64LeO32`"
        )
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload32LeO64`"
        )
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload64LeO64`"
        )
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore32LeO64`"
        )
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore64LeO64`"
        )
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload32LeZ`"
        )
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload64LeZ`"
        )
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore32LeZ`"
        )
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore64LeZ`"
        )
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload32LeG32`"
        )
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload64LeG32`"
        )
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore32LeG32`"
        )
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore64LeG32`"
        )
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad128O32`"
        )
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Vstore128LeO32`"
        )
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad128Z`"
        )
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Vstore128LeZ`"
        )
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad128G32`"
        )
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Vstore128LeG32`"
        )
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fmov`"
        )
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Vmov`"
        )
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
            "eBPF has no non-integer register file for `BitcastIntFromFloat32`"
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
            "eBPF has no non-integer register file for `BitcastIntFromFloat64`"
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
            "eBPF has no non-integer register file for `BitcastFloatFromInt32`"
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
            "eBPF has no non-integer register file for `BitcastFloatFromInt64`"
        )
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FConst32`"
        )
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FConst64`"
        )
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Feq32`"
        )
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fneq32`"
        )
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Flt32`"
        )
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Flteq32`"
        )
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Feq64`"
        )
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fneq64`"
        )
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Flt64`"
        )
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Flteq64`"
        )
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FSelect32`"
        )
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FSelect64`"
        )
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F32FromF64`"
        )
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F64FromF32`"
        )
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F32FromX32S`"
        )
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F32FromX32U`"
        )
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F32FromX64S`"
        )
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F32FromX64U`"
        )
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F64FromX32S`"
        )
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F64FromX32U`"
        )
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F64FromX64S`"
        )
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F64FromX64U`"
        )
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF32S`"
        )
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF32U`"
        )
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF64S`"
        )
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF64U`"
        )
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF32S`"
        )
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF32U`"
        )
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF64S`"
        )
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF64U`"
        )
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF32SSat`"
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
            "eBPF has no non-integer register file for `X32FromF32USat`"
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
            "eBPF has no non-integer register file for `X32FromF64SSat`"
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
            "eBPF has no non-integer register file for `X32FromF64USat`"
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
            "eBPF has no non-integer register file for `X64FromF32SSat`"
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
            "eBPF has no non-integer register file for `X64FromF32USat`"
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
            "eBPF has no non-integer register file for `X64FromF64SSat`"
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
            "eBPF has no non-integer register file for `X64FromF64USat`"
        )
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FCopySign32`"
        )
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FCopySign64`"
        )
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fadd32`"
        )
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fsub32`"
        )
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fmul32`"
        )
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fdiv32`"
        )
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fmaximum32`"
        )
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fminimum32`"
        )
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Ftrunc32`"
        )
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Ffloor32`"
        )
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fceil32`"
        )
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fnearest32`"
        )
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fsqrt32`"
        )
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fneg32`"
        )
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fabs32`"
        )
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fadd64`"
        )
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fsub64`"
        )
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fmul64`"
        )
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fdiv64`"
        )
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fmaximum64`"
        )
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fminimum64`"
        )
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Ftrunc64`"
        )
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Ffloor64`"
        )
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fceil64`"
        )
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fnearest64`"
        )
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fsqrt64`"
        )
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fneg64`"
        )
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fabs64`"
        )
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Vconst128`"
        )
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad8x8SZ`"
        )
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad8x8UZ`"
        )
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad16x4LeSZ`"
        )
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad16x4LeUZ`"
        )
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad32x2LeSZ`"
        )
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad32x2LeUZ`"
        )
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `XExtractV8x16`"
        )
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `XExtractV16x8`"
        )
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `XExtractV32x4`"
        )
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `XExtractV64x2`"
        )
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FExtractV32x4`"
        )
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FExtractV64x2`"
        )
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertX8`"
        )
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertX16`"
        )
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertX32`"
        )
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertX64`"
        )
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertF32`"
        )
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertF64`"
        )
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VShuffle`"
        )
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xadd128.tag()),
            registers: [
                operands.into_low.register.number(),
                operands.into_high.register.number(),
                operands.lhs_low.register.number(),
                operands.lhs_high.register.number(),
                operands.rhs_low.register.number(),
                operands.rhs_high.register.number(),
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xsub128.tag()),
            registers: [
                operands.into_low.register.number(),
                operands.into_high.register.number(),
                operands.lhs_low.register.number(),
                operands.lhs_high.register.number(),
                operands.rhs_low.register.number(),
                operands.rhs_high.register.number(),
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xwidemul64S.tag()),
            registers: [
                operands.into_low.register.number(),
                operands.into_high.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xwidemul64U.tag()),
            registers: [
                operands.into_low.register.number(),
                operands.into_high.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicLoadI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicLoadI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicLoadI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicLoadI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicLoadI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicLoadI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicLoadI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicStoreI8.tag()),
            registers: [
                0,
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicStoreI16Little.tag()),
            registers: [
                0,
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicStoreI16Big.tag()),
            registers: [
                0,
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicStoreI32Little.tag()),
            registers: [
                0,
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicStoreI32Big.tag()),
            registers: [
                0,
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicStoreI64Little.tag()),
            registers: [
                0,
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicStoreI64Big.tag()),
            registers: [
                0,
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicCompareAndSwapI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicCompareAndSwapI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicCompareAndSwapI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "an atomic instruction needs an open record"
            )
        })?;
        let into = crate::packet::held(crate::packet::Holding {
            register: operands.into.register,
            registers: REGISTERS,
        })?;
        let base = crate::packet::held(crate::packet::Holding {
            register: operands.base.register,
            registers: REGISTERS,
        })?;
        let operand = crate::packet::held(crate::packet::Holding {
            register: operands.operand.register,
            registers: REGISTERS,
        })?;
        let displacement =
            i16::try_from(operands.displacement).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "an atomic displacement exceeds the native encoding"
                )
            })?;
        let next = self.written.checked_add(3).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "atomic instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "atomic step count overflow"
            )
        })?;
        self.code
            .get_mut(self.written..next)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the atomic instruction exceeds its arena"
                )
            })?
            .copy_from_slice(&[
                Insn {
                    opcode: 0xbf,
                    registers: Register::R0.number() | (into.number() << 4),
                    offset: 0,
                    immediate: 0,
                },
                Insn {
                    opcode: 0xc3,
                    registers: base.number() | (operand.number() << 4),
                    offset: displacement,
                    immediate: 0xf1,
                },
                Insn {
                    opcode: 0xbf,
                    registers: into.number() | (Register::R0.number() << 4),
                    offset: 0,
                    immediate: 0,
                },
            ]);
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicCompareAndSwapI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "an atomic instruction needs an open record"
            )
        })?;
        let into = crate::packet::held(crate::packet::Holding {
            register: operands.into.register,
            registers: REGISTERS,
        })?;
        let base = crate::packet::held(crate::packet::Holding {
            register: operands.base.register,
            registers: REGISTERS,
        })?;
        let operand = crate::packet::held(crate::packet::Holding {
            register: operands.operand.register,
            registers: REGISTERS,
        })?;
        let displacement =
            i16::try_from(operands.displacement).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "an atomic displacement exceeds the native encoding"
                )
            })?;
        let next = self.written.checked_add(3).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "atomic instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "atomic step count overflow"
            )
        })?;
        self.code
            .get_mut(self.written..next)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the atomic instruction exceeds its arena"
                )
            })?
            .copy_from_slice(&[
                Insn {
                    opcode: 0xbf,
                    registers: Register::R0.number() | (into.number() << 4),
                    offset: 0,
                    immediate: 0,
                },
                Insn {
                    opcode: 0xdb,
                    registers: base.number() | (operand.number() << 4),
                    offset: displacement,
                    immediate: 0xf1,
                },
                Insn {
                    opcode: 0xbf,
                    registers: into.number() | (Register::R0.number() << 4),
                    offset: 0,
                    immediate: 0,
                },
            ]);
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicCompareAndSwapI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAddI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAddI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAddI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAddI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAddI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAddI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAddI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSubI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSubI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSubI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSubI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSubI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSubI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSubI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAndI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAndI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAndI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAndI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAndI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAndI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicAndI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicNandI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicNandI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicNandI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicNandI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicNandI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicNandI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicNandI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicOrI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicOrI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicOrI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicOrI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicOrI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicOrI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicOrI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicXorI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicXorI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicXorI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicXorI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicXorI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicXorI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicXorI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicExchangeI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicExchangeI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicExchangeI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicExchangeI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicExchangeI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicExchangeI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicExchangeI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMinI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMinI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMinI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMinI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMinI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMinI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMinI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMaxI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMaxI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMaxI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMaxI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMaxI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMaxI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicSignedMaxI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMinI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMinI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMinI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMinI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMinI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMinI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMinI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMaxI8.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMaxI16Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMaxI16Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMaxI32Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMaxI32Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMaxI64Little.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicUnsignedMaxI64Big.tag()),
            registers: [
                operands.into.register.number(),
                operands.base.register.number(),
                operands.operand.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::AtomicFence.tag()),
            registers: [0, 0, 0, 0, 0, 0],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorSplat8X128`"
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
            "eBPF has no non-integer register file for `VectorLoadX128`"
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
            "eBPF has no non-integer register file for `VectorStoreX128`"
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
            "eBPF has no non-integer register file for `VectorCompareEq8X128`"
        )
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorAndX128`"
        )
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorOrX128`"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorBitmask8X128`"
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
            "eBPF has no non-integer register file for `VectorSwizzle8X128`"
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
            "eBPF has no non-integer register file for `VectorShiftLeft8X128`"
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
            "eBPF has no non-integer register file for `VectorShiftRightUnsigned8X128`"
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
            "eBPF has no non-integer register file for `VectorShiftRightSigned8X128`"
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
            "eBPF has no non-integer register file for `VectorShuffle8X128`"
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
            "eBPF has no non-integer register file for `VectorCompareSlt8X128`"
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
            "eBPF has no non-integer register file for `VectorCompareSlteq8X128`"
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
            "eBPF has no non-integer register file for `VectorCompareUlt8X128`"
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
            "eBPF has no non-integer register file for `VectorCompareUlteq8X128`"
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
            "eBPF has no non-integer register file for `VectorSplat8X256`"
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
            "eBPF has no non-integer register file for `VectorLoadX256`"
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
            "eBPF has no non-integer register file for `VectorStoreX256`"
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
            "eBPF has no non-integer register file for `VectorCompareEq8X256`"
        )
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorAndX256`"
        )
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorOrX256`"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorBitmask8X256`"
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
            "eBPF has no non-integer register file for `VectorSwizzle8X256`"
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
            "eBPF has no non-integer register file for `VectorShiftLeft8X256`"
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
            "eBPF has no non-integer register file for `VectorShiftRightUnsigned8X256`"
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
            "eBPF has no non-integer register file for `VectorShiftRightSigned8X256`"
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
            "eBPF has no non-integer register file for `VectorShuffle8X256`"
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
            "eBPF has no non-integer register file for `VectorSplat8X512`"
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
            "eBPF has no non-integer register file for `VectorLoadX512`"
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
            "eBPF has no non-integer register file for `VectorStoreX512`"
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
            "eBPF has no non-integer register file for `VectorCompareEq8X512`"
        )
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorAndX512`"
        )
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorOrX512`"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorBitmask8X512`"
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
            "eBPF has no non-integer register file for `VectorSwizzle8X512`"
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
            "eBPF has no non-integer register file for `VectorShiftLeft8X512`"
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
            "eBPF has no non-integer register file for `VectorShiftRightUnsigned8X512`"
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
            "eBPF has no non-integer register file for `VectorShiftRightSigned8X512`"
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
            "eBPF has no non-integer register file for `VectorShuffle8X512`"
        )
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8U32O64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8S32O64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeU32O64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeS32O64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeO64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad64LeO64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore8O64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore16LeO64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore32LeO64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore64LeO64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8U32G64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8S32G64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeU32G64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeS32G64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeG64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad64LeG64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore8G64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore16LeG64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore32LeG64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore64LeG64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeS64O32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeS64Z.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeS64G32.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeS64G32Bne.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeS64O64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeS64G64.tag()),
            registers: [
                operands.value.register.number(),
                operands.memory.register.number(),
                operands.bound.register.number(),
                operands.address.register.number(),
                0,
                0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32BeS64O32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                0,
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorXorX128`"
        )
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8U32X32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8S32X32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeU32X32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeS32X32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeX32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad64LeX32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeS64X32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore8X32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore16LeX32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore32LeX32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore64LeX32.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8U32X64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad8S32X64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeU32X64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad16LeS32X64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeX64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad64LeX64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XLoad32LeS64X64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore8X64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore16LeX64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore32LeX64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::XStore64LeX64.tag()),
            registers: [
                operands.value.register.number(),
                operands.base.register.number(),
                operands.index.register.number(),
                0,
                0,
                0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xsgt32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xsgteq32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xugt32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xugteq32.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xsgt64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xsgteq64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xugt64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xugteq64.tag()),
            registers: [
                operands.into.register.number(),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgt32.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgteq32.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXugt32.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXugteq32.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgt64.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXsgteq64.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a branch needs an open record"
            )
        })?;
        let lhs = crate::packet::held(crate::packet::Holding {
            register: operands.lhs.register,
            registers: REGISTERS,
        })?;
        let rhs = crate::packet::held(crate::packet::Holding {
            register: operands.rhs.register,
            registers: REGISTERS,
        })?;
        let at = u32::try_from(self.written).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the branch slot exceeds u32"
            )
        })?;
        *self.code.get_mut(self.written).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the branch needs one instruction slot"
            )
        })? = Insn {
            opcode: 0x2d,
            registers: lhs.number() | (rhs.number() << 4),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        };
        self.written += 1;
        self.note(at, operands.target)?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the branch step count overflowed"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        let at = self.assemble(|assembler| {
            assembler.branch(
                u32::from(Opcode::BrIfXugteq64.tag()),
                operands.lhs.register.number(),
                operands.rhs.register.number(),
                0,
                UNRESOLVED_TRANSFER,
            )
        })?;
        self.note(at, operands.target)?;
        self.stepped()
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no native `MemoryCopy` instruction")
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no native `MemoryMove` instruction")
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no native `MemorySet` instruction")
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no native `MemoryCompare` instruction"
        )
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no native `MemoryCopy8` instruction")
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no native `MemoryCopy64` instruction")
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a data-object address needs an open record"
            )
        })?;
        let into = crate::abi::REGISTERS
            .get(..REGISTERS)
            .and_then(|registers| {
                registers.get(usize::from(operands.into.register.number()))
            })
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the data-object address destination has no native \
                     register"
                )
            })?;
        let next = self.written.checked_add(2).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "data-object address instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "data-object address step count overflow"
            )
        })?;
        let at = u32::try_from(self.written).map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "data-object address location exceeds u32"
            )
        })?;
        let relocation = self
            .symbol_relocations
            .get_mut(self.symbol_relocation_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the eBPF data-symbol relocation arena is full"
                )
            })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF data-object address exceeds its instruction arena"
            )
        })?;
        // The pair stays the zeroed scalar wide constant `Xpcadd` leaves,
        // and the two rows part ways in the lists beside the arena rather
        // than in the words: `Xpcadd` names a byte of the linked allocation
        // and its site is a `DataRelocation` a loader patches directly,
        // while this row names a byte of one numbered data object whose
        // placement no emitter sees, so its site carries the object's
        // number and waits in the symbolic list until `bind_data` hears
        // where that object begins.
        room.copy_from_slice(&[
            Insn {
                opcode: 0x18,
                registers: into.number(),
                offset: 0,
                immediate: 0,
            },
            Insn::EMPTY,
        ]);
        *relocation = SymbolRelocation {
            at,
            target_index: operands.target_index,
            target_offset: operands.target_offset,
        };
        self.symbol_relocation_count += 1;
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF cannot materialize the linked-image address for `FunctionAddress`"
        )
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xlowbits32U6.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                operands.by,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            operation: u32::from(Opcode::Xlowbits64U6.tag()),
            registers: [
                operands.into.register.number(),
                operands.from.register.number(),
                operands.by,
                0,
                0,
                0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
            private_slot: None,
        };
        self.assemble(|assembler| assembler.lower(&selected, None))?;
        self.stepped()
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no instruction for `XaddBrIfXneq32I32`"
        )
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no instruction for `XaddBrIfXneq64I32`"
        )
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no instruction for `Xacc32U32`")
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "an unsigned immediate needs an open record"
            )
        })?;
        let lhs = crate::packet::held(crate::packet::Holding {
            register: operands.lhs.register,
            registers: REGISTERS,
        })?;
        let next = self.written.checked_add(3).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate step count overflow"
            )
        })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate exceeds the instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x18,
                registers: Register::R0.number(),
                offset: 0,
                immediate: operands.rhs.cast_signed(),
            },
            Insn {
                opcode: 0x00,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x0f,
                registers: lhs.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no instruction for `Xand32U32`")
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "an unsigned immediate needs an open record"
            )
        })?;
        let lhs = crate::packet::held(crate::packet::Holding {
            register: operands.lhs.register,
            registers: REGISTERS,
        })?;
        let next = self.written.checked_add(3).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate instruction count overflow"
            )
        })?;
        let step = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate step count overflow"
            )
        })?;
        let room = self.code.get_mut(self.written..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "unsigned immediate exceeds the instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0x18,
                registers: Register::R0.number(),
                offset: 0,
                immediate: operands.rhs.cast_signed(),
            },
            Insn {
                opcode: 0x00,
                registers: 0,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x5f,
                registers: lhs.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
        ]);
        self.written = next;
        self.steps = step;
        Ok(())
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no ePipe host-run instruction")
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no runtime work-read instruction")
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "eBPF has no runtime work-abort instruction")
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "eBPF has no targeted runtime work-wake instruction"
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
            "eBPF has no current runtime work-wake instruction"
        )
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let displacement = crate::packet::absolute(crate::packet::Absolute {
            displacement: operands.displacement,
            maximum: 2147483647,
            bias: 0,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 48,
                registers: 0,
                offset: 0,
                immediate: displacement,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: None,
            maximum_offset: 2147483647,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let offset = crate::packet::held(crate::packet::Holding {
            register: operands.offset.register,
            registers: REGISTERS,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (offset.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R0.number()
                    | (Register::R10.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 80,
                registers: Register::R0.number() << 4,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: Some(offset),
            maximum_offset: 2147483647,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let displacement = crate::packet::absolute(crate::packet::Absolute {
            displacement: operands.displacement,
            maximum: 2147483647,
            bias: 0,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 40,
                registers: 0,
                offset: 0,
                immediate: displacement,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: None,
            maximum_offset: 2147483647,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let offset = crate::packet::held(crate::packet::Holding {
            register: operands.offset.register,
            registers: REGISTERS,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (offset.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R0.number()
                    | (Register::R10.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 72,
                registers: Register::R0.number() << 4,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: Some(offset),
            maximum_offset: 2147483647,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let displacement = crate::packet::absolute(crate::packet::Absolute {
            displacement: operands.displacement,
            maximum: 2147483647,
            bias: 0,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 32,
                registers: 0,
                offset: 0,
                immediate: displacement,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: None,
            maximum_offset: 2147483647,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let offset = crate::packet::held(crate::packet::Holding {
            register: operands.offset.register,
            registers: REGISTERS,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (offset.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R0.number()
                    | (Register::R10.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 64,
                registers: Register::R0.number() << 4,
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: Some(offset),
            maximum_offset: 2147483647,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let displacement = crate::packet::absolute(crate::packet::Absolute {
            displacement: operands.displacement,
            maximum: 1048575,
            bias: -2097152,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 48,
                registers: 0,
                offset: 0,
                immediate: displacement,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: None,
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let offset = crate::packet::held(crate::packet::Holding {
            register: operands.offset.register,
            registers: REGISTERS,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (offset.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R0.number()
                    | (Register::R10.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 80,
                registers: Register::R0.number() << 4,
                offset: 0,
                immediate: -2097152,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: Some(offset),
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let displacement = crate::packet::absolute(crate::packet::Absolute {
            displacement: operands.displacement,
            maximum: 1048575,
            bias: -2097152,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 40,
                registers: 0,
                offset: 0,
                immediate: displacement,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: None,
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let offset = crate::packet::held(crate::packet::Holding {
            register: operands.offset.register,
            registers: REGISTERS,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (offset.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R0.number()
                    | (Register::R10.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 72,
                registers: Register::R0.number() << 4,
                offset: 0,
                immediate: -2097152,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: Some(offset),
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let displacement = crate::packet::absolute(crate::packet::Absolute {
            displacement: operands.displacement,
            maximum: 1048575,
            bias: -2097152,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 32,
                registers: 0,
                offset: 0,
                immediate: displacement,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: None,
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let offset = crate::packet::held(crate::packet::Holding {
            register: operands.offset.register,
            registers: REGISTERS,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (offset.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R0.number()
                    | (Register::R10.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 64,
                registers: Register::R0.number() << 4,
                offset: 0,
                immediate: -2097152,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: Some(offset),
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let displacement = crate::packet::absolute(crate::packet::Absolute {
            displacement: operands.displacement,
            maximum: 1048575,
            bias: -1048576,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 48,
                registers: 0,
                offset: 0,
                immediate: displacement,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: None,
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let offset = crate::packet::held(crate::packet::Holding {
            register: operands.offset.register,
            registers: REGISTERS,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (offset.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R0.number()
                    | (Register::R10.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 80,
                registers: Register::R0.number() << 4,
                offset: 0,
                immediate: -1048576,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: Some(offset),
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let displacement = crate::packet::absolute(crate::packet::Absolute {
            displacement: operands.displacement,
            maximum: 1048575,
            bias: -1048576,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 40,
                registers: 0,
                offset: 0,
                immediate: displacement,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: None,
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let offset = crate::packet::held(crate::packet::Holding {
            register: operands.offset.register,
            registers: REGISTERS,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (offset.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R0.number()
                    | (Register::R10.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 72,
                registers: Register::R0.number() << 4,
                offset: 0,
                immediate: -1048576,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: Some(offset),
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let displacement = crate::packet::absolute(crate::packet::Absolute {
            displacement: operands.displacement,
            maximum: 1048575,
            bias: -1048576,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 32,
                registers: 0,
                offset: 0,
                immediate: displacement,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: None,
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        let offset = crate::packet::held(crate::packet::Holding {
            register: operands.offset.register,
            registers: REGISTERS,
        })?;
        let first = self.written;
        let next = first.checked_add(19).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet instruction count overflow"
            )
        })?;
        let record = self
            .packet_records
            .get_mut(self.packet_count)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "no packet record slot remains"
                )
            })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet load needs nineteen instruction slots"
            )
        })?;
        room.copy_from_slice(&[
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            Insn {
                opcode: 0x7b,
                registers: Register::R10.number() | (offset.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 0xbf,
                registers: Register::R6.number() | (context.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x79,
                registers: Register::R0.number()
                    | (Register::R10.number() << 4),
                offset: -456,
                immediate: 0,
            },
            Insn {
                opcode: 64,
                registers: Register::R0.number() << 4,
                offset: 0,
                immediate: -1048576,
            },
            Insn {
                opcode: 0xbf,
                registers: answer.number() | (Register::R0.number() << 4),
                offset: 0,
                immediate: 0,
            },
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
            crate::packet::EMPTY_SLOT,
        ]);
        *record = Some(crate::packet::Record {
            first,
            answer,
            context,
            offset: Some(offset),
            maximum_offset: 1048575,
        });
        self.packet_count += 1;
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        *self.code.get_mut(self.written).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet boundary needs one instruction"
            )
        })? = Insn {
            opcode: 0x61,
            registers: answer.number() | (context.number() << 4),
            offset: 0,
            immediate: 0,
        };
        self.written += 1;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let context = crate::packet::held(crate::packet::Holding {
            register: operands.context.register,
            registers: REGISTERS,
        })?;
        *self.code.get_mut(self.written).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet boundary needs one instruction"
            )
        })? = Insn {
            opcode: 0x61,
            registers: answer.number() | (context.number() << 4),
            offset: 4,
            immediate: 0,
        };
        self.written += 1;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        use ::polyasm_format::register::Register;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a packet instruction needs an open record"
            )
        })?;
        let answer = crate::packet::held(crate::packet::Holding {
            register: operands.answer.register,
            registers: REGISTERS,
        })?;
        let start = crate::packet::held(crate::packet::Holding {
            register: operands.start.register,
            registers: REGISTERS,
        })?;
        let end = crate::packet::held(crate::packet::Holding {
            register: operands.end.register,
            registers: REGISTERS,
        })?;
        let scratch = crate::abi::REGISTERS
            .get(REGISTERS)
            .copied()
            .filter(|register| *register < Register::R10)
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    Unsupported,
                    "the packet range predicate needs one private eBPF register"
                )
            })?;
        // Linux's packet range proof records at most MAX_PACKET_OFF bytes.
        // Reject the original unsigned value before encoding an immediate.
        let length = u16::try_from(operands.length).map_err(|_| {
            ::wasm_direct_core::error::error!(
                Unsupported,
                "Linux eBPF packet range proofs cannot exceed 65535 bytes"
            )
        })?;
        let first = self.written;
        let next =
            first
                .checked_add(crate::packet::RANGE_SLOTS)
                .ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        OutOfMemory,
                        "packet range instruction count overflow"
                    )
                })?;
        let room = self.code.get_mut(first..next).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the eBPF packet range exceeds its instruction arena"
            )
        })?;
        room.copy_from_slice(&[
            Insn {
                opcode: 0xbf,
                registers: scratch.number() | (start.number() << 4),
                offset: 0,
                immediate: 0,
            },
            Insn {
                opcode: 0x2d,
                registers: start.number() | (end.number() << 4),
                offset: 5,
                immediate: 0,
            },
            Insn {
                opcode: 0x07,
                registers: scratch.number(),
                offset: 0,
                immediate: i32::from(length),
            },
            Insn {
                opcode: 0xad,
                registers: scratch.number() | (start.number() << 4),
                offset: 3,
                immediate: 0,
            },
            Insn {
                opcode: 0x2d,
                registers: scratch.number() | (end.number() << 4),
                offset: 2,
                immediate: 0,
            },
            Insn {
                opcode: 0xb7,
                registers: answer.number(),
                offset: 0,
                immediate: 1,
            },
            Insn {
                opcode: 0x05,
                registers: 0,
                offset: 1,
                immediate: 0,
            },
            Insn {
                opcode: 0xb7,
                registers: answer.number(),
                offset: 0,
                immediate: 0,
            },
        ]);
        self.written = next;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "packet step count overflow"
            )
        })?;
        Ok(())
    }

    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opens while another stands open")
        }
        if self.opened_count == STEPS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        if REGISTERS >= FRAME_POINTER.to_usize() {
            bail!(
                InvalidInput,
                "Linux eBPF reserves R0 and holds nine PolyASM registers, not {REGISTERS}"
            )
        }
        self.packet_count = 0;
        self.open = Some(record);
        self.record_slot = self.written;
        self.fixup_count = 0;
        self.steps = 0;
        self.frame_bytes = NO_FRAME_BYTES;
        self.frame_peak = NO_FRAME_BYTES;
        self.labels = [None; STEPS];
        self.frame_labels = [None; STEPS];
        self.falls_through = true;
        Ok(())
    }

    #[inline]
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
                    "a transfer reaches further than eBPF's signed halfword displacement spells"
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
        let mut addresses = [false; STEPS];
        for at in self.data_relocations[..self.data_relocation_count]
            .iter()
            .map(|site| site.at)
            .chain(
                self.symbol_relocations[..self.symbol_relocation_count]
                    .iter()
                    .map(|site| site.at),
            )
        {
            let slot = addresses.get_mut(at as usize).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "a data address leaves its instruction arena"
                )
            })?;
            *slot = true;
        }
        let protect_borrowed = self.private_spills[..self.written]
            .iter()
            .chain(&self.private_restores[..self.written])
            .any(Option::is_some);
        for previous in &self.opened[..self.opened_count] {
            let first = previous.first as usize;
            let end = first + previous.count as usize;
            if !self.private_spills[first..end]
                .iter()
                .chain(&self.private_restores[first..end])
                .any(Option::is_some)
            {
                crate::spill::resolve::<STEPS>(crate::spill::Resolving {
                    code: &mut self.code[first..end],
                    spills: &self.private_spills[first..end],
                    restores: &self.private_restores[first..end],
                    addresses: &addresses[first..end],
                    frame_peak: previous.frame_bytes,
                    ceiling: self.options.stack_bytes.min(448),
                    protect_borrowed,
                })?;
            }
        }
        self.frame_peak =
            crate::spill::resolve::<STEPS>(crate::spill::Resolving {
                code: &mut self.code[self.record_slot..self.written],
                spills: &self.private_spills[self.record_slot..self.written],
                restores: &self.private_restores
                    [self.record_slot..self.written],
                addresses: &addresses[self.record_slot..self.written],
                frame_peak: self.frame_peak,
                ceiling: self.options.stack_bytes.min(448),
                protect_borrowed,
            })?;
        self.frame_peak =
            crate::packet::resolve::<STEPS>(crate::packet::Resolving {
                code: &mut self.code[..self.written],
                records: &self.packet_records[..self.packet_count],
                frame_peak: self.frame_peak,
                first: self.record_slot,
            })?;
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
        crate::spill::calls(crate::spill::Calls {
            opened: &self.opened[..self.opened_count],
            relocations: &self.relocations[..self.relocation_count],
        })?;
        self.fixup_count = 0;
        Ok(count.to_usize().saturating_mul(INSTRUCTION_BYTES))
    }

    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        let Labeled { step } = labeled;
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
        let frame =
            self.frame_labels.get_mut(step.to_usize()).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "a frame label exceeds the step arena"
                )
            })?;
        if let Some(bytes) = *frame {
            if self.falls_through && self.frame_bytes != bytes {
                bail!(
                    InvalidInput,
                    "a label joins incompatible stack frame extents"
                )
            }
            self.frame_bytes = bytes;
            self.falls_through = true;
        }
        *frame = Some(self.frame_bytes);
        let Some(slot) = self.labels.get_mut(step.to_usize()) else {
            bail!(OutOfMemory, "this machine holds no further landing")
        };
        let Some(at) = u32::try_from_usize(self.written) else {
            bail!(OutOfMemory, "this machine wrote past what a step can count")
        };
        *slot = Some(at);
        Ok(())
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        let Called { record, machine } = called;
        match machine.machine() {
            Some(index) => bail!(
                Unsupported,
                "record {record} is placed on machine {index}, and eBPF has no cross-machine call instruction"
            ),
            None => bail!(
                Unsupported,
                "record {record} is stepped elsewhere, and eBPF has no cross-machine call instruction"
            ),
        }
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        let Trapped { refusal, .. } = trapped;
        self.assemble(|assembler| assembler.trap(refusal.code()))?;
        self.stepped()
    }
}

impl<P: Program + ?Sized, const REGISTERS: usize, const STEPS: usize> Machine<P>
    for BpfMachine<REGISTERS, STEPS>
{
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        let Bounding { program, record } = bounding;
        program.length(record).to_usize()
    }
}
