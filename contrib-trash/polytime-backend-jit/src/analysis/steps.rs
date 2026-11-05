//! The one form every pass in this crate reads and rewrites.
//!
//! A program arrives as container bytes and is opened exactly once: linked so
//! that every record has a program counter, then decoded so that every transfer
//! names an instruction, apart from an address. What the passes see is one flat
//! array of steps and one array of bodies naming ranges over it, so a rewrite
//! is an index assignment and every step stays in place until emission.

extern crate alloc;

use alloc::{collections::BTreeMap, vec::Vec};

use ::polyasm_format::SectionKind;
use ::polyasm_format::bank::Bank;
use ::polyasm_format::bank::SCHEMA_SLOTS;
use ::polyasm_format::executable::{
    self, AbiParam, Opcode, Relocation, RelocationKind, RelocationTarget,
    STACK_POINTER,
};
use ::polyasm_format::ir::{Program, Site};
use ::polyasm_format::register::Register;
use ::polytime_core::Result;
use ::polytime_core::portable::{container, decode, link};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

/// Answers whether one opcode carries a wide immediate.
///
/// Read off the operand schema the registry publishes, so a row that gains one
/// is carried by this with this file unchanged. Two schemas name a hundred and
/// twenty-eight bits: the three byte shuffles carry theirs beside three
/// registers, and the vector constant carries the same width beside one.
#[inline]
pub(crate) fn carries_mask(opcode: Opcode) -> bool {
    crate::schema::schema(opcode).wide_constant
}

/// What one step becomes when a pass rewrites it.
///
/// Every operand field of a step, so that [`Bodies::rewrite`] carries all of
/// them together. A pass naming a new row answers what that row reads out of
/// each field, and the type is what makes it answer: every rewrite spells every
/// field.
///
/// The transfer a step reaches lives apart from this record. A landing is a
/// position in the body, apart from an operand of the row, and every pass that
/// rewrites a step sets it separately, so one place says where a branch goes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rewritten {
    /// The registry row this step becomes.
    pub opcode: Opcode,
    /// The registers that row names, in schema order.
    ///
    /// A slot the row's schema leaves unnamed is `None`, apart from register
    /// zero, which is the format's own reading: `Register` names the
    /// thirty-two the specification declares, and an empty slot carries
    /// zero numbers.
    pub regs: [Option<Register>; SCHEMA_SLOTS],
    /// The signed immediate that row names, where it names one.
    ///
    /// A row whose schema names none leaves the field the decoder left, which
    /// is a plain value, because every reading of such a row leaves it unread.
    pub immediate: i64,
    /// The unsigned word that row names, where it names one.
    pub aux: u32,
    /// The record a relocation names, where that row's schema names one.
    ///
    /// A relocation says a record and a distance into it, apart from a
    /// resolved address, because the address is known once the records are
    /// laid down. A row naming a relocation is the one that reads this.
    pub target_index: u32,
    /// The distance into that record the relocation names, in bytes from the
    /// record's own start.
    pub target_offset: u32,
    /// The amount a stepped branch adds to its register before it compares it.
    ///
    /// Its own field, apart from [`Self::immediate`] and [`Self::aux`].
    /// `XaddBrIfXneq32I32` carries three constants (the step, the value it
    /// compares the sum against and the landing), and those two fields hold
    /// two of them, so this third field keeps the step from being read
    /// back as the comparand or as the landing, which would end the turn
    /// on the wrong pass silently.
    pub step: i32,
}

/// One decoded instruction in the form the passes rewrite.
#[derive(Clone, Debug)]
pub struct Step {
    /// The named instruction this step performs.
    pub opcode: Opcode,
    /// The registers the operand schema named, in schema order.
    ///
    /// A slot the schema leaves unnamed is `None`, apart from zero, which is
    /// register zero's own number, so every reader that counts registers
    /// counts the named slots alone.
    pub regs: [Option<Register>; SCHEMA_SLOTS],
    /// The signed immediate the operand schema named.
    pub immediate: i64,
    /// The unsigned immediate the operand schema named.
    pub aux: u32,
    /// The record a relocation named, where the operand schema names one.
    ///
    /// A relocation is a record and a distance into it, apart from a resolved
    /// address, because the address is known once the records are laid down. A
    /// step whose schema names a relocation is the one that reads this.
    pub target_index: u32,
    /// The distance into that record the relocation named, in bytes from the
    /// record's own start.
    pub target_offset: u32,
    /// The amount a stepped branch adds to its register before it compares it.
    ///
    /// The reason it is a field of its own is [`Rewritten::step`]'s.
    pub step: i32,
    /// Index of the step this transfer names, absent where this step names
    /// zero transfers or where the decoder left the transfer unresolved.
    ///
    /// An `Option`, because a pass that rewrites
    /// a target computes it, and one addition on a reserved index would hand
    /// back a real step number the emitter would then jump to.
    pub target: Option<u32>,
    /// The image address a relocation resolved for this step.
    ///
    /// A field of its own, apart from the one above, which is what
    /// [`::polyasm_format::decode::Fields`] and
    /// [`::polytime_core::portable::decode`] both split it into first. The two
    /// numbers are spelled in the same four wire bytes and are two different
    /// numbers: a target is a displacement from the step that carries it, and
    /// this is a place in the linked image. Held apart, `Xpcadd` keeps one
    /// statement per field: a reader rebasing a target leaves a record's
    /// address as it stands, and a pass scrubbing the landing of a row that
    /// names none keeps the address.
    ///
    /// A plain value, for the reason `Fields` states: the decoder read the
    /// bytes the linker wrote the way it reads an immediate, with zero
    /// resolution. A row that names zero addresses leaves it unread, exactly
    /// as a row carrying zero wide immediates leaves [`Step::mask`]
    /// unread.
    pub address: u32,
    /// Whether the linked address is available, including address zero.
    pub address_resolved: bool,
    /// Where this step's jump table begins in the table arena.
    pub table: u32,
    /// How many arms this step's jump table carries.
    pub table_len: u32,
    /// Where this step's wide immediate sits in the mask arena.
    ///
    /// An index, apart from the value, because the value is one hundred and
    /// twenty-eight bits and four opcodes out of six hundred and eighty-five
    /// carry one; holding it here would cost every other step the space. Which
    /// steps carry one is the registry's answer, apart from any flag kept
    /// beside this index, so a step whose opcode names zero wide immediates is
    /// read apart from it, and what this holds for one of those is the arena's
    /// length at the moment it was pushed.
    pub mask: u32,
    /// Whether emission still writes this step.
    pub live: bool,
    /// Whether some transfer in this body lands on this step.
    pub landed: bool,
    /// The program counter the guest's own image gave this step.
    ///
    /// This is the counter the guest is written against, apart from any
    /// counter assigned here: a stop names the site a guest is shown, and
    /// a pass that drops the steps around this one leaves it in place.
    pub pc: u32,
}

impl Step {
    /// Answers whether this step ends the run it sits in.
    #[inline]
    pub(crate) const fn closes(&self) -> bool {
        matches!(self.opcode, Opcode::Ret | Opcode::Jump | Opcode::Trap)
    }

    /// Answers whether this step reaches somewhere besides the next one.
    ///
    /// The stepped branch is asked by its **layout**, apart from
    /// [`::polyasm_format::transfer::branches`], which names the four layouts
    /// whose whole content is a comparison and a landing. `SteppedTarget`
    /// stands outside them (it carries an addition as well), so the
    /// registry answers `no` for it, correctly, to the question that
    /// function asks.
    ///
    /// The question here is the other one: does this step reach somewhere
    /// besides the next. It does, and a row that carried a landing while this
    /// answered `false` would be a transfer every reachability walk skipped and
    /// every pass took for part of a straight run.
    ///
    /// Dedicated ePipe and runtime lifecycle rows enter host code and return to
    /// the next guest step. They therefore split a straight run like the
    /// generic host call, and [`Self::reads_target`] records independently that
    /// each of them carries zero guest landings. Packet observations also split
    /// straight runs: an invalid load ends the entire program, and boundaries
    /// keep their context identity across mutations. A range predicate carries
    /// a bound tied to its original pointers, so it also separates the runs
    /// while both outcomes continue. Each continues at the next step, with zero
    /// local landings.
    pub(crate) const fn transfers(&self) -> bool {
        ::polyasm_format::packet::effects(self.opcode).is_some()
            || ::polyasm_format::spill::effect(self.opcode).is_some()
            || matches!(
                self.opcode,
                Opcode::Jump
                    | Opcode::BrTable32
                    | Opcode::EpipeRunHost
                    | Opcode::RuntimeWorkRead
                    | Opcode::RuntimeWorkAbort
                    | Opcode::RuntimeWorkWake
                    | Opcode::RuntimeWorkWakeCurrent
            )
            || matches!(
                self.opcode.operand_layout(),
                ::polyasm_format::executable::OperandLayout::SteppedTarget
            )
            || ::polyasm_format::transfer::branches(self.opcode)
            || ::polyasm_format::transfer::calls(self.opcode)
    }

    /// Answers whether this step reads the frame the body stands in.
    ///
    /// Two spellings reach one frame and both are asked here. `XmovFp` and its
    /// three neighbours read the frame pointer, which is the reading a producer
    /// that leaves the stack pointer unnamed uses. A producer that lays its
    /// slots out against the register the ABI names as the stack pointer
    /// reaches the same window with ordinary arithmetic and an ordinary
    /// address, and a body of that shape carries zero frame opcodes among the
    /// steps that touch it.
    ///
    /// Asking only the first spelling is what let a body's reservation be
    /// dropped while its stores still stood at the stack pointer plus a
    /// displacement. The stores then landed above the pointer the entry
    /// seeded, which on the outermost frame is the first byte past the guest
    /// reservation, and the run took a fault there rather than a stop.
    ///
    /// The bank is read off the registry beside the register, because the
    /// stack pointer is a number in the integer file and the same number in
    /// the floating-point or vector file names something else entirely.
    pub(crate) fn reads_frame(&self) -> bool {
        matches!(
            self.opcode,
            Opcode::XmovFp
                | Opcode::XmovLr
                | Opcode::PushFrameSave
                | Opcode::PopFrameRestore
        ) || self.names_stack_pointer()
    }

    /// Answers whether any slot of this step names the ABI's stack pointer.
    ///
    /// Slot by slot, so that a row naming an integer condition beside three
    /// floats answers for the condition alone. A slot the registry leaves
    /// unnamed answers `None` and is stepped over, and a slot the decoder left
    /// empty holds [`NO_REGISTER`], which differs from the stack pointer.
    ///
    /// [`NO_REGISTER`]: ::polytime_core::consts::NO_REGISTER
    fn names_stack_pointer(&self) -> bool {
        self.opcode
            .banks()
            .slots()
            .iter()
            .zip(self.regs.iter())
            .any(|(bank, register)| {
                matches!(bank, Some(Bank::Integer))
                    && register
                        .is_some_and(|register| register == STACK_POINTER)
            })
    }

    /// Answers how many argument registers this step's entry carries.
    ///
    /// PolyASM spells an entry that moves registers as its own opcode, and the
    /// count rides in the operand schema. A pass that reaches past an entry,
    /// or drops one, drops that move with it, so the count is what says
    /// whether reaching past is a saving or a lost argument.
    ///
    /// The **number** is read off the registry, apart from this file. The
    /// schemas are five names, each carrying its arity by name, so how many
    /// registers each of them names is [`::polyasm_format::bank::banks`]'s
    /// answer.
    ///
    /// **Which** schemas those are is [`crate::schema::Schema`]'s answer, apart
    /// from a `matches!` here. A `matches!` over a schema falls to `false` for
    /// a schema it left unnamed, and falling to `false` here is an entry
    /// answering that it carries zero arguments, so a pass reaching past it
    /// would drop the moves silently. That module is one exhaustive match, so a
    /// schema that splits breaks the build there, loudly.
    ///
    /// Zero for every step apart from an entry, which is what makes it safe to
    /// ask of any step: zero registers named is zero moves to lose.
    pub(crate) const fn call_arguments(&self) -> usize {
        if !crate::schema::schema(self.opcode).enters_a_record {
            return 0;
        }
        ::polyasm_format::bank::banks(self.opcode).named()
    }

    /// Answers whether this step's transfer reads a relative target.
    pub(crate) const fn reads_target(&self) -> bool {
        ::polyasm_format::packet::effects(self.opcode).is_none()
            && ::polyasm_format::spill::effect(self.opcode).is_none()
            && self.transfers()
            && !matches!(
                self.opcode,
                Opcode::CallIndirect
                    | Opcode::CallIndirectHost
                    | Opcode::EpipeRunHost
                    | Opcode::RuntimeWorkRead
                    | Opcode::RuntimeWorkAbort
                    | Opcode::RuntimeWorkWake
                    | Opcode::RuntimeWorkWakeCurrent
                    | Opcode::BrTable32
            )
    }
}

/// One record's decoded body, as a range over the step array.
#[derive(Clone, Debug)]
pub struct Body {
    /// The record number the image gave this body.
    pub record: u32,
    /// Where this body's name begins in the name arena.
    pub name: u32,
    /// How many bytes this body's name carries.
    pub name_len: u32,
    /// Index of this body's first step.
    pub first: u32,
    /// How many steps this body carries.
    pub count: u32,
    /// The program counter the linked image gave this body.
    pub pc: u32,
    /// How far one fetch of the whole body advances the program counter.
    pub code_size: u32,
    /// Whether this body's frame is dropped.
    pub frame_elided: bool,
    /// How many registers this body's answer occupies, absent where the image
    /// states no count.
    ///
    /// Read off the linked function's declared returns through
    /// [`::polyasm_format::answer::answered`], apart from any count made here.
    /// The image carries the declaration, and this arena keeps it across the
    /// boundary, so a machine reaching a `Ret` reads how many registers it
    /// writes back.
    pub answers: Option<u32>,
}

/// Every step, body and byte one opened program carries.
#[derive(Clone, Debug, Default)]
pub struct Bodies {
    bodies: Vec<Body>,
    parameters: BTreeMap<u32, Vec<AbiParam>>,
    returns: BTreeMap<u32, Vec<AbiParam>>,
    /// Immutable input provenance, indexed by original instruction site.
    address_relocations: Vec<AddressRelocation>,
    data: Vec<u8>,
    names: Vec<u8>,
    steps: Vec<Step>,
    /// Every wide immediate a step carries, laid end to end.
    ///
    /// Only the byte shuffles reach it, so it is empty for almost every
    /// program. It is an arena rather than a field on [`Step`] for the reason
    /// [`Step::mask`] gives: one hundred and twenty-eight bits on every step
    /// to serve three opcodes.
    masks: Vec<u128>,
    /// Every step's jump-table arms, laid end to end.
    ///
    /// An arm is an `Option` because a switch slot no case claimed and no
    /// default covers reaches nothing, and that has to be told apart from an
    /// arm reaching step zero.
    tables: Vec<Option<u32>>,
    /// The record a run begins at, absent where the image named no entry.
    entry: Option<u32>,
}

impl Bodies {
    pub(super) fn declared_parameters(&self, record: u32) -> Option<&[AbiParam]> {
        self.parameters.get(&record).map(Vec::as_slice)
    }

    pub(super) fn declared_returns(&self, record: u32) -> Option<&[AbiParam]> {
        self.returns.get(&record).map(Vec::as_slice)
    }

    /// Input provenance at original sites; later rewrites keep their own.
    #[inline]
    pub fn address_relocations(&self) -> &[AddressRelocation] {
        &self.address_relocations
    }

    /// Opens one container's records into the form the passes read.
    ///
    /// The envelope is read through [`container::decode`], apart from taking
    /// the payload and looking for a section table in it. A container carries
    /// its payload one of two ways: a source-language artifact writes its
    /// domain records ahead of the section table, and a transitional artifact
    /// with zero domain records begins with the table itself. Reading the table
    /// directly opens the second kind alone, so this door reads the envelope
    /// both ways, as the emitter does, and the two readers of one format agree.
    ///
    /// The heap's end is handed in here for the same shape of reason. `None`
    /// there is a stop, apart from a permissive default: an image carrying
    /// either heap boundary record is turned away with `InvalidModule`, and
    /// every guest whose allocator is reached carries both. So this door hands
    /// the heap's end over and opens exactly the images it exists to open, the
    /// same bytes the emitter opens.
    ///
    /// The host lends memory according to the executable's pointer width.
    /// [`::polytime_core::geometry::stack_base_for`] supplies the lowest
    /// address of that guest's private stack as its heap boundary.
    /// The emitter and body reader link against this same boundary.
    ///
    /// A host that lends nothing answers nothing, and an image that carries no
    /// boundary record is placed the same either way, so a program with no
    /// allocator opens exactly as it did.
    ///
    /// # Why each door reads the stop it was handed
    ///
    /// The three passes below stop in some forty places between them and every
    /// one of those stops carries a source coordinate as a **value**:
    /// [`::polytime_core::portable::error::Error`] holds a
    /// [`::core::panic::Location`] its `Display` writes out, which is the one
    /// thing that says which of the forty answered. A `let Ok(..) else` drops
    /// that value unbound, and the `From` that `?` runs answers
    /// `Error::from_kind`, which carries a category alone, so both spellings
    /// would hand a reader this line in place of the stop that answered.
    ///
    /// Each door reads the stop it is handed into its own words, so the
    /// upstream coordinate travels in the message the log carries. The category
    /// narrows to `InvalidData` at all three because that is what a door onto
    /// an image answers, and callers of this read the place from the message.
    #[::wasm_direct_core::tracing::instrument(
        name = "open_bodies",
        level = Level::INFO,
        err(Display),
    )]
    pub fn open(program: &[u8]) -> Result<Self> {
        Self::open_with_heap_end(program, None)
    }

    /// Opens a program linked against one stated heap boundary.
    ///
    /// [`Bodies::open`] links against the host geometry's stack base for the
    /// image's pointer width. A machine that lends its own linear block (the
    /// freestanding AArch64 image of `polytime-machine-host`, whose heap ends
    /// where the container's `memory_bytes` says) links the same bytes
    /// against that block, and hands the same boundary here, so the rows
    /// these bodies answer name the addresses its own link placed. `None`
    /// keeps the geometry's boundary.
    pub fn open_with_heap_end(
        program: &[u8],
        heap_end: Option<u64>,
    ) -> Result<Self> {
        let container::ExecutableContainer { header, sections } =
            match container::decode(program) {
                Ok(opened) => opened,
                Err(stopped) => {
                    bail!(
                        InvalidData,
                        "the bytes hold no polyasm container: {stopped}"
                    )
                }
            };
        let section = sections
            .iter()
            .find(|section| {
                section.standardized_kind() == SectionKind::PolytimeExecutable
            })
            .ok_or_else(|| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::InvalidData,
                )
            })?;
        let original = executable::decode(section).map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidData,
            )
        })?;
        let width = original.pointer_width().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidData,
            )
        })?;
        let linked = match link::link(link::Linkable {
            sections: &sections,
            header,
            heap_end: heap_end
                .or_else(|| ::polytime_core::geometry::stack_base_for(width)),
        }) {
            Ok(linked) => linked,
            Err(stopped) => {
                bail!(InvalidData, "the image fails to link: {stopped}")
            }
        };
        let decoded = match decode::decode(&linked.functions) {
            Ok(decoded) => decoded,
            Err(stopped) => {
                bail!(
                    InvalidData,
                    "the linked bodies fail to decode: {stopped}"
                )
            }
        };
        let mut opened = Self {
            data: linked.data.clone(),
            entry: header.entry,
            ..Default::default()
        };
        for raw in &linked.functions {
            let Some(function) = decoded.function_by_record(raw.record) else {
                bail!(InvalidData, "linked body the decoder left unnamed")
            };
            let source = original
                .functions()
                .get(raw.record.to_usize())
                .ok_or_else(|| {
                    ::wasm_direct_core::error::Error::from_kind(
                        ::wasm_direct_core::error::ErrorKind::InvalidData,
                    )
                })?;
            let mut originals = source.instructions();
            let first = opened.step_count()?;
            let name = opened.push_name(&raw.name)?;
            for offset in 0..function.count {
                let Some(instruction) = decoded.at(function.first + offset)
                else {
                    bail!(InvalidData, "a body ends before the decoder said")
                };
                if instruction.function != raw.record {
                    bail!(
                        InvalidData,
                        "a body reaches past its own last step into another"
                    )
                }
                let arms = &instruction.arms;
                let Some(table_len) = u32::try_from_usize(arms.len()) else {
                    bail!(
                        OutOfMemory,
                        "a jump table carries more arms than the numbering \
                         names"
                    )
                };
                let table = opened.push_table(arms)?;
                let mask = opened.push_mask(&Masking {
                    opcode: instruction.opcode,
                    value: instruction.mask,
                })?;
                let Some(original_instruction) = originals.next() else {
                    bail!(InvalidData, "original body ends before linked body")
                };
                let wide_data = original_instruction.opcode()
                    == Opcode::DataAddress
                    && instruction.opcode == Opcode::Xconst64;
                if original_instruction.opcode() != instruction.opcode
                    && !wide_data
                {
                    bail!(InvalidData, "linking changed the instruction opcode")
                }
                let mut address_resolved = instruction.opcode == Opcode::Xpcadd;
                let mut relocation = Relocated {
                    target_index: instruction.address_target_index,
                    target_offset: instruction.address_target_offset,
                    address: instruction.address,
                };
                let namespace = match instruction.opcode {
                    Opcode::DataAddress => Some(RelocationTarget::Data),
                    Opcode::FunctionAddress => Some(RelocationTarget::Function),
                    _ => None,
                };
                if let Some(namespace) = namespace {
                    let wire = original_instruction
                        .operands()
                        .as_ptr()
                        .addr()
                        .checked_sub(source.code().as_ptr().addr())
                        .and_then(|offset| offset.checked_add(1))
                        .and_then(|offset| u32::try_from(offset).ok())
                        .ok_or_else(|| {
                            ::wasm_direct_core::error::Error::from_kind(
                            ::wasm_direct_core::error::ErrorKind::InvalidData,
                        )
                        })?;
                    if let Some(named) = source
                        .relocations()
                        .iter()
                        .find(|named| named.offset == wire)
                    {
                        if named.target != namespace
                            || !matches!(
                                named.kind,
                                RelocationKind::Absolute32
                                    | RelocationKind::Absolute64
                            )
                        {
                            bail!(
                                InvalidData,
                                "address operand has an incompatible relocation"
                            )
                        }
                        let effective = i128::from(named.target_offset)
                            + i128::from(named.addend);
                        let Ok(effective) = u32::try_from(effective) else {
                            bail!(
                                InvalidData,
                                "address displacement leaves its record"
                            )
                        };
                        address_resolved = true;
                        relocation = Relocated {
                            target_index: named.target_index,
                            target_offset: effective,
                            address: instruction.address_target_index,
                        };
                        opened.address_relocations.push(AddressRelocation {
                            site: Site {
                                record: raw.record,
                                index: offset,
                            },
                            relocation: named.clone(),
                            effective_address: instruction.address_target_index,
                        });
                    }
                }
                opened.push_step(Step {
                    opcode: instruction.opcode,
                    regs: instruction.regs,
                    immediate: instruction.immediate,
                    aux: instruction.aux,
                    target_index: relocation.target_index,
                    target_offset: relocation.target_offset,
                    step: instruction.step,
                    target: instruction.target_index,
                    address: relocation.address,
                    address_resolved,
                    table,
                    table_len,
                    mask,
                    live: true,
                    landed: false,
                    pc: instruction.pc,
                })?;
            }
            let after = opened.step_count()?;
            let Some(count) =
                after.checked_sub(first).filter(|count| *count != u32::ZERO)
            else {
                bail!(InvalidData, "a defined record carries no step at all")
            };
            let Some(name_len) = u32::try_from_usize(raw.name.len()) else {
                bail!(OutOfMemory, "a record name outgrew the numbering")
            };
            opened.push_body(Body {
                record: raw.record,
                name,
                name_len,
                first,
                count,
                pc: raw.start,
                code_size: raw.code_size,
                frame_elided: false,
                answers: ::polyasm_format::answer::answered(&raw.returns),
            })?;
            opened.parameters.insert(raw.record, raw.params.clone());
            opened.returns.insert(raw.record, raw.returns.clone());
        }
        Ok(opened)
    }

    /// Opens a program with no record in it yet.
    ///
    /// What [`crate::analysis::ir`] fills, one record at a time, when a program
    /// arrives as an [`::polyasm_format::ir::PolyasmIr`] in place of bytes.
    pub(crate) fn empty(named: Opening<'_>) -> Self {
        let Opening { entry, data } = named;
        Self {
            data: data.to_vec(),
            entry,
            ..Default::default()
        }
    }

    /// Carries declared ABI facts through a change of instruction storage.
    pub(crate) fn carry_declarations(
        &mut self,
        program: &(impl Program + ?Sized),
    ) {
        for ordinal in 0..program.records() {
            let Some(record) = program.record(ordinal) else {
                continue;
            };
            if let Some(parameters) = program.parameters(ordinal) {
                self.parameters.insert(record.ordinal, parameters.to_vec());
            }
            if let Some(returns) = program.returns(ordinal) {
                self.returns.insert(record.ordinal, returns.to_vec());
            }
        }
    }

    /// Answers how many steps this program holds across every body.
    ///
    /// A count, and it stops rather than saturating:
    /// every step number in this crate is a `u32`, so an arena that outgrew
    /// the numbering would hand back a number naming some other step.
    #[inline]
    pub(crate) fn step_count(&self) -> Result<u32> {
        let Some(count) = u32::try_from_usize(self.steps.len()) else {
            bail!(OutOfMemory, "more steps than the numbering names")
        };
        Ok(count)
    }

    /// Adds one body, which must name steps this arena holds.
    ///
    /// Stops at the numbering limit so that [`Bodies::records`] answers its
    /// count with an infallible conversion: the stop here is what bounds the
    /// length, and this is the one place positioned to bound it.
    ///
    /// Stops a body that begins at or before the one before it, which is
    /// what [`Bodies::owning`] searches on. Both doors push a body's steps
    /// and then the body, so `first` is the arena's length at the moment the
    /// record was opened and rises with every record — and a search that
    /// rests on that has to be able to say so. This is where it is said: an
    /// order nothing established is an order a binary search silently reads the
    /// wrong body out of.
    #[inline]
    pub(crate) fn push_body(&mut self, body: Body) -> Result<()> {
        if u32::try_from_usize(self.bodies.len() + 1).is_none() {
            bail!(OutOfMemory, "more records than the numbering names")
        }
        if self
            .bodies
            .last()
            .is_some_and(|last| last.first >= body.first)
        {
            bail!(
                InvalidData,
                "a record begins at or before the record pushed before it"
            )
        }
        self.bodies.push(body);
        Ok(())
    }

    /// Adds one body's name and answers where it went.
    pub(crate) fn push_name(&mut self, name: &str) -> Result<u32> {
        let Some(at) = u32::try_from_usize(self.names.len()) else {
            bail!(OutOfMemory, "more name bytes than the numbering names")
        };
        self.names.extend_from_slice(name.as_bytes());
        Ok(at)
    }

    /// Adds one step to the flat array.
    #[inline]
    pub(crate) fn push_step(&mut self, step: Step) -> Result<()> {
        if u32::try_from_usize(self.steps.len() + 1).is_none() {
            bail!(OutOfMemory, "more steps than the numbering names")
        }
        self.steps.push(step);
        Ok(())
    }

    /// Adds one step's jump table and answers where it went.
    pub(crate) fn push_table(&mut self, arms: &[Option<u32>]) -> Result<u32> {
        let Some(at) = u32::try_from_usize(self.tables.len()) else {
            bail!(OutOfMemory, "more table arms than the numbering names")
        };
        self.tables.extend_from_slice(arms);
        Ok(at)
    }

    /// Adds one step's wide immediate and answers where it went.
    ///
    /// The opcode decides whether anything is stored, because the registry is
    /// what says which rows carry one. A step that carries none stores
    /// nothing and is given the arena's current length, which nothing reads:
    /// [`Bodies::mask_of`] asks the registry the same question before it
    /// indexes.
    pub(crate) fn push_mask(&mut self, named: &Masking) -> Result<u32> {
        let &Masking { opcode, value } = named;
        let Some(at) = u32::try_from_usize(self.masks.len()) else {
            bail!(OutOfMemory, "more wide immediates than the numbering names")
        };
        if carries_mask(opcode) {
            self.masks.push(value);
        }
        Ok(at)
    }

    /// Answers the linked read-only and writable data the image carries.
    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Answers the record the container named its entry, or `None` where it
    /// named none.
    #[inline]
    pub const fn entry(&self) -> Option<u32> {
        self.entry
    }

    /// Answers every body, in table order.
    #[inline]
    pub fn bodies(&self) -> &[Body] {
        &self.bodies
    }

    /// Answers every body, in table order, for a pass that rewrites one.
    #[inline]
    pub(crate) fn bodies_mut(&mut self) -> &mut [Body] {
        &mut self.bodies
    }

    /// Answers every step, in program counter order.
    #[inline]
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// Answers every step, in program counter order, for a pass.
    #[inline]
    pub(crate) fn steps_mut(&mut self) -> &mut [Step] {
        &mut self.steps
    }

    /// Answers one step's jump table, as indices **into the record that holds
    /// it**.
    ///
    /// Record-local, which is the numbering every other landing in
    /// [`::polyasm_format::ir`] is stated in: a transfer's target and a table's
    /// arms are one kind of number, and an arena holding them in one numbering
    /// keeps one row to one numbering. It is also the one numbering
    /// [`Program::at`] lends, because a row borrows its arms straight out of
    /// this arena and `&self` keeps them where they are.
    ///
    /// A reader that wants the flat index asks [`Bodies::owning`] for the
    /// record's window and rebases through [`program_target`]. That is one
    /// function called at each of them, the same sum stated once.
    ///
    /// A step whose recorded span sits partly outside the arena answers zero
    /// arms in place of reaching past it: the span is written by
    /// [`Bodies::push_table`] and read back here, and a table naming arms the
    /// arena lacks is a switch with zero cases, apart from a fault.
    ///
    /// [`Program::at`]: ::polyasm_format::ir::Program::at
    #[inline]
    pub fn table(&self, step: &Step) -> &[Option<u32>] {
        let start = step.table.to_usize();
        self.tables
            .get(start..start + step.table_len.to_usize())
            .unwrap_or_default()
    }

    /// Answers the wide immediate one step carries, and nothing where the
    /// step carries none.
    ///
    /// Zero is a wide immediate a shuffle names, so zero stays a value and
    /// `None` is the word for a row that names zero wide immediates. Both
    /// absences answer `None` and they are one statement to a reader: a step
    /// whose opcode the registry says carries none, and a step whose recorded
    /// index fell outside the arena, are each a step with zero wide immediates
    /// to give. The second is stopped, apart from being reached past, for the
    /// reason [`Bodies::table`] answers zero arms: the span is this crate's
    /// own.
    ///
    /// A caller that needs one asks and is answered, and a caller handed
    /// `None` for a row whose schema names a wide constant stops there
    /// rather than emitting an invented number.
    #[inline]
    pub fn mask_of(&self, step: &Step) -> Option<u128> {
        if !carries_mask(step.opcode) {
            return None;
        }
        self.masks.get(step.mask.to_usize()).copied()
    }

    /// Answers one body's name.
    ///
    /// An unnamed body answers an empty name for the same reason
    /// [`Bodies::table`] answers no arms: the span is this crate's own, and a
    /// body whose span fell outside the arena has no name to give.
    #[inline]
    pub fn name(&self, body: &Body) -> &[u8] {
        let start = body.name.to_usize();
        self.names
            .get(start..start + body.name_len.to_usize())
            .unwrap_or_default()
    }

    /// Answers the range of steps one body covers.
    ///
    /// The end saturates rather than wrapping: a body whose first step plus
    /// its count leaves the numbering names every step from its first to the
    /// arena's end, which is empty wherever the arena is shorter, and a
    /// wrapping sum would name a range beginning after it ends.
    #[inline]
    pub fn range(body: &Body) -> ::core::ops::Range<usize> {
        body.first.to_usize()..body.first.saturating_add(body.count).to_usize()
    }

    /// Answers where the record holding one step sits in the flat array.
    ///
    /// A search over the bodies, apart from arithmetic on the index, because
    /// the arena is covered by bodies wherever they reach, and a body whose
    /// extent outran the arena covers zero steps. A step every body leaves
    /// unclaimed answers `None`, and every reader of a record-local landing
    /// then stops in place of rebasing against whichever record happened to be
    /// first.
    ///
    /// A binary search, because [`Bodies::live_within`] asks this of every
    /// transfer of every body and a walk over five thousand records at each of
    /// them would be the pass itself. What makes the search legal is the stop
    /// in [`Bodies::push_body`]: bodies rise by `first`, and that established
    /// order is what the search rests on.
    ///
    /// The containment is still checked after the search. `partition_point`
    /// answers the last record beginning at or before the index, which is the
    /// only candidate; whether the index is inside its extent is a second
    /// question, and a record whose extent ended earlier holds nothing here.
    #[inline]
    pub(crate) fn owning(&self, index: u32) -> Option<Window> {
        let at = index.to_usize();
        let after = self.bodies.partition_point(|body| body.first <= index);
        let body = self.bodies.get(after.checked_sub(1)?)?;
        Self::range(body).contains(&at).then_some(Window {
            first: body.first,
            count: body.count,
        })
    }

    /// Answers the steps one body owns, and nothing where its extent is past
    /// the arena.
    ///
    /// The extent is checked here, once for the body, so a pass that walks it
    /// reads a slice whose length is its own and indexes nothing. A pass that
    /// read the arena per step would check the same extent again on every step
    /// of every body, and this is a compiled path.
    #[inline]
    pub fn window(&self, body: &Body) -> &[Step] {
        self.steps.get(Self::range(body)).unwrap_or_default()
    }

    /// Answers the steps one body owns, for a pass that rewrites them.
    ///
    /// The mutable half of [`Self::window`], checking the extent once for the
    /// same reason.
    #[inline]
    pub fn window_mut(&mut self, body: &Body) -> &mut [Step] {
        self.steps.get_mut(Self::range(body)).unwrap_or_default()
    }

    /// Replaces one step with the row it becomes, operands and all.
    ///
    /// A step is what it is decoded as and nothing else. There is no wire form
    /// kept beside it: the bytes a record arrived as are read once, in
    /// [`Self::open`], and a pass that rewrites a step has nothing left to keep
    /// in step with. Anything that needs bytes again encodes them from the
    /// step, because a copy of the operands would go stale the first time a
    /// pass moved a transfer, which an earlier pass did.
    ///
    /// **Every operand field moves, and that is the whole of why this takes a
    /// [`Rewritten`] in place of an opcode and registers.** A rewrite that
    /// replaced two fields and left `immediate` and `aux` holding whatever the
    /// row being overwritten had put there would make a step claim to be one
    /// row while carrying another's comparand. A row is its operands; handing
    /// over half of them is handing over a different row.
    pub(crate) fn rewrite(&mut self, named: &Rewriting) {
        let &Rewriting { index, into } = named;
        let Some(step) = self.steps.get_mut(index) else {
            return;
        };
        if (step.opcode, step.target_index, step.target_offset)
            != (into.opcode, into.target_index, into.target_offset)
        {
            step.address_resolved = false;
        }
        step.opcode = into.opcode;
        step.regs = into.regs;
        step.immediate = into.immediate;
        step.aux = into.aux;
        step.target_index = into.target_index;
        step.target_offset = into.target_offset;
        step.step = into.step;
    }

    /// Answers the first live step at or after `index` **without leaving the
    /// record that holds it**.
    ///
    /// `None` where `index` names an absent step, where every record leaves it
    /// unclaimed, or where every step from it to the end of its record is dead.
    /// Takes and answers an `Option` so that a caller threading one target into
    /// another spells the absent case as `None`.
    ///
    /// **The bound is the whole of it.** A walk over the flat array would
    /// resolve a transfer whose landing and every step after it in its own
    /// record were dropped to the first live step of *the next record*, and
    /// [`crate::analysis::passes::thread_jumps`] would write that back as the
    /// transfer's target. A jump stays inside the body it sits in, so the
    /// search stays inside the record: the walk resolves a landing against the
    /// ordinals of the body it is directing, and the trait states a landing
    /// within a record.
    ///
    /// It was invisible for as long as the door that reads the arena back
    /// answered `None` for the whole row. It is visible now because that door
    /// stops one row rather than answering nothing, which is what a stop
    /// is for.
    pub fn live_within(&self, index: Option<u32>) -> Option<u32> {
        let index = index?;
        let window = self.owning(index)?;
        let end = window.first.checked_add(window.count)?.to_usize();
        let mut cursor = index.to_usize();
        while cursor < end {
            let step = self.steps.get(cursor)?;
            if step.live {
                return u32::try_from(cursor).ok();
            }
            cursor += 1;
        }
        None
    }

    /// Answers the record one call step enters, or why it enters none.
    ///
    /// The body is found by the **range** the target sits inside, apart from
    /// matching a first step, and then the target is held against that body's
    /// first *live* step. Both halves are needed and each covers what the other
    /// leaves open: a body whose own first step a pass dropped is entered at
    /// the first step that survived, so matching `first` answers `None` for it;
    /// and an empty body's first live step is the next body's, so matching on
    /// the live step alone answers whichever body the search reached first.
    ///
    /// It stands here, beside neither caller, so the walk and the door that
    /// answers [`::polyasm_format::ir::Program::callee`] read it one way: a
    /// call that a pass retargeted onto the first surviving step of its callee
    /// is a call both the walk and the door resolve, one program, one call, one
    /// answer.
    ///
    /// A step that makes zero direct calls is the caller's question, apart from
    /// this one's: this answers where a call goes, and asking it of a row that
    /// makes zero calls asks the wrong thing.
    pub fn entered(&self, step: &Step) -> Result<u32> {
        let Some(target) = self.live_within(step.target) else {
            bail!(InvalidData, "a call names nothing that survived")
        };
        let Some(body) = self
            .bodies
            .iter()
            .find(|body| Self::range(body).contains(&target.to_usize()))
        else {
            bail!(InvalidData, "a call reaches outside every body")
        };
        if self.live_within(Some(body.first)) != Some(target) {
            bail!(InvalidData, "a call reaches into the middle of a body")
        }
        Ok(body.record)
    }

    /// Marks every step some transfer in the program lands on.
    pub fn mark_landings(&mut self) {
        for step in &mut self.steps {
            step.landed = false;
        }
        let mut landings = Vec::new();
        for body in &self.bodies {
            let held = Window {
                first: body.first,
                count: body.count,
            };
            for step in self.window(body) {
                if !step.live {
                    continue;
                }
                if let Some(target) = self.live_within(step.target) {
                    landings.push(target);
                }
                for arm in self.table(step) {
                    if let Some(landing) =
                        self.live_within(self::program_target(Rebasing {
                            index: *arm,
                            window: held,
                        }))
                    {
                        landings.push(landing);
                    }
                }
            }
            if let Some(entry) = self.live_within(Some(body.first)) {
                landings.push(entry);
            }
        }
        for landing in landings {
            if let Some(step) = self.steps.get_mut(landing.to_usize()) {
                step.landed = true;
            }
        }
    }
}

/// Where one record's steps sit in the flat array this crate holds.
///
/// A pair with names because the two are the same type. `first` is an index
/// into the whole program and `count` is a length, and nothing about `u32`
/// says which is which — a call handing them over the other way round rebases
/// every transfer of the record against its own length and compiles without a
/// word. Both readings below take this rather than two numbers, so there is
/// one place the pair is built and the compiler holds every caller to it.
///
/// It stands here, beside the arena: the flat numbering is this file's, and a
/// jump table's arms are held record-local, so the two readings are what every
/// reader of a landing goes through, apart from one module's private
/// arithmetic.
#[derive(Copy, Clone, Debug)]
pub struct Window {
    /// The index this record's first step sits at.
    pub first: u32,
    /// How many steps this record owns.
    pub count: u32,
}

/// Rebases a program-wide step index onto the record that holds it.
///
/// This crate holds every step of every record in one flat array, and
/// [`::polyasm_format::ir`] states a landing **within** a record, so an index
/// leaving this type has the record's own start subtracted. Handing the flat
/// index straight through names a step of some other record, and every pass
/// that follows a branch through the trait follows it somewhere else
/// entirely.
///
/// Every index outside the record answers `None`: an absent index, one below
/// the record's start, or one at or past its last step. Those are the same
/// three stops `polytime-core` makes when it builds its own view of a program,
/// and the two agree so one program reads one way.
#[inline]
pub fn local_target(named: Rebasing) -> Option<u32> {
    let Rebasing { index, window } = named;
    let local = index?.checked_sub(window.first)?;
    (local < window.count).then_some(local)
}

/// Rebases a record-local step index into the flat array this crate holds.
///
/// The inverse of [`local_target`]. A local index at or past the record's own
/// step count names no step of that record, so it answers `None` rather than
/// the step of whichever record happens to follow it.
#[inline]
pub fn program_target(named: Rebasing) -> Option<u32> {
    let Rebasing { index, window } = named;
    let local = index?;
    (local < window.count).then_some(())?;
    window.first.checked_add(local)
}

/// What an arena is opened empty with.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Opening<'a> {
    /// The record the program declares as its entry, where it declares one.
    pub entry: Option<u32>,
    /// The program's own data section, carried across unchanged.
    pub data: &'a [u8],
}

/// One wide immediate, beside the row that carries it.
///
/// The opcode decides whether the value is stored at all, so the two travel
/// together: a value pushed for the wrong row is a slot the registry says
/// nothing reads.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Masking {
    /// The row the wide immediate belongs to.
    pub opcode: Opcode,
    /// The wide immediate itself.
    pub value: u128,
}

/// The exact input relocation and linked address at an original wire site.
///
/// This is immutable source provenance. Rewrites and allocation consume the
/// effective symbolic operands, whose unsigned distance includes the addend.
/// The linker bounds both data and function relocations to their named record,
/// so every accepted effective distance fits the existing operand width.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressRelocation {
    /// Original function record and instruction ordinal.
    pub site: Site,
    /// Original wire offset, namespace, ordinal, distance and signed addend.
    pub relocation: Relocation,
    /// Linked effective address, distinct from the original symbol ordinal.
    pub effective_address: u32,
}

/// Symbolic emission operands beside their linked effective address.
#[derive(Copy, Clone, Debug)]
struct Relocated {
    target_index: u32,
    target_offset: u32,
    address: u32,
}

/// One step of the arena, and the row it is being rewritten into.
///
/// A whole row, apart from an opcode beside some registers, for the reason
/// [`Rewritten`] states: half a row handed over is a different row.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Rewriting {
    /// Which step of the arena is rewritten.
    pub index: usize,
    /// The row it becomes.
    pub into: Rewritten,
}

/// One step index, and the record's span it is rebased against.
///
/// Both [`local_target`] and [`program_target`] read exactly this. Named, a
/// caller hands one record's window to that record's index by writing the field
/// names, and the direction the rebasing goes is the function's name, apart
/// from the argument order.
#[derive(Copy, Clone, Debug)]
pub struct Rebasing {
    /// The index being rebased, absent where nothing resolved one.
    pub index: Option<u32>,
    /// The span of the record it is rebased against.
    pub window: Window,
}
