//! The one form every pass in this crate reads and rewrites.
//!
//! A program arrives as container bytes and is opened exactly once: linked so
//! that every record has a program counter, then decoded so that every
//! transfer names an instruction and never an address. What the passes see
//! is one flat array of steps and one array of bodies naming ranges over it,
//! so a rewrite is an index assignment and nothing is moved until emission.

extern crate alloc;

use alloc::vec::Vec;

use ::polyasm_format::SectionKind;
use ::polyasm_format::bank::Bank;
use ::polyasm_format::bank::SCHEMA_SLOTS;
use ::polyasm_format::executable::{
    self, Opcode, Relocation, RelocationKind, RelocationTarget, STACK_POINTER,
};
use ::polyasm_format::ir::Site;
use ::polyasm_format::register::Register;
use ::polytime_core::Result;
use ::polytime_core::portable::{container, decode, link};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

/// Answers whether one opcode carries a wide immediate.
///
/// Read off the operand schema the registry publishes and never off a list of
/// the shuffles written here, so a row that gains one is carried by this
/// without a word. Two schemas name a hundred and twenty-eight bits: the
/// three byte shuffles carry theirs beside three registers, and the vector
/// constant carries the same width beside one.
#[inline]
pub(crate) fn carries_mask(opcode: Opcode) -> bool {
    crate::schema::schema(opcode).wide_constant
}

/// What one step becomes when a pass rewrites it.
///
/// Every operand field of a step, so that [`Bodies::rewrite`] cannot carry
/// some of them and leave the rest behind. A pass naming a new row has to
/// answer what that row reads out of each field, and the type is what makes
/// it answer: there is no way to spell "this opcode, and whatever was in the
/// immediate before".
///
/// The transfer a step reaches is not here. A landing is a position in the
/// body rather than an operand of the row, every pass that rewrites a step
/// sets it separately, and one carried here would be a second place to say
/// where a branch goes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Rewritten {
    /// The registry row this step becomes.
    pub opcode: Opcode,
    /// The registers that row names, in schema order.
    ///
    /// A slot the row's schema leaves unnamed is `None` and never register
    /// zero, which is the format's own reading: `Register` names the
    /// thirty-two the specification declares, and a slot carrying no register
    /// carries no number either.
    pub regs: [Option<Register>; SCHEMA_SLOTS],
    /// The signed immediate that row names, where it names one.
    ///
    /// A row whose schema names none leaves the field the decoder would have
    /// left, which is not a sentinel because no reading of such a row looks
    /// at it.
    pub immediate: i64,
    /// The unsigned word that row names, where it names one.
    pub aux: u32,
    /// The record a relocation names, where that row's schema names one.
    ///
    /// A relocation says a record and a distance into it rather than a
    /// resolved address, because nothing knows the address until the records
    /// are laid down. A row naming no relocation never reads this.
    pub target_index: u32,
    /// The distance into that record the relocation names, in bytes from the
    /// record's own start.
    pub target_offset: u32,
    /// The amount a stepped branch adds to its register before it tests it.
    ///
    /// Its own field and never folded into [`Self::immediate`] or
    /// [`Self::aux`]. `XaddBrIfXneq32I32` carries three constants — the step,
    /// the value it compares the sum against and the landing — and those two
    /// fields already hold two of them, so a step written into either would
    /// be read back as the comparand or as the landing and the turn would end
    /// on the wrong pass with nothing refusing.
    pub step: i32,
}

/// One decoded instruction in the form the passes rewrite.
#[derive(Clone, Debug)]
pub struct Step {
    /// The named instruction this step performs.
    pub opcode: Opcode,
    /// The registers the operand schema named, in schema order.
    ///
    /// A slot the schema leaves unnamed is `None`. It stood as a `u8` array
    /// where an unnamed slot decoded as zero, which is register zero's own
    /// number, so every reader that counted registers counted a slot that
    /// names none as naming `R0`.
    pub regs: [Option<Register>; SCHEMA_SLOTS],
    /// The signed immediate the operand schema named.
    pub immediate: i64,
    /// The unsigned immediate the operand schema named.
    pub aux: u32,
    /// The record a relocation named, where the operand schema names one.
    ///
    /// A relocation is a record and a distance into it and not a resolved
    /// address, because the address is not known until the records are laid
    /// down. A step whose schema names no relocation never reads this.
    pub target_index: u32,
    /// The distance into that record the relocation named, in bytes from the
    /// record's own start.
    pub target_offset: u32,
    /// The amount a stepped branch adds to its register before it tests it.
    ///
    /// The reason it is a field of its own is [`Rewritten::step`]'s.
    pub step: i32,
    /// Index of the step this transfer names, absent where this step names
    /// no transfer or where the decoder could not resolve one.
    ///
    /// An `Option`, because a pass that rewrites
    /// a target computes it, and one addition on a reserved index would hand
    /// back a real step number the emitter would then jump to.
    pub target: Option<u32>,
    /// The image address a relocation resolved for this step.
    ///
    /// A field of its own and not the one above, which is what
    /// [`::polyasm_format::decode::Fields`] and
    /// [`::polytime_core::portable::decode`] both split it into first. The two
    /// numbers are spelled in the same four wire bytes and are not the same
    /// number: a target is a displacement from the step that carries it, and
    /// this is a place in the linked image. Held together, `Xpcadd` was a row
    /// with two statements — every reader that rebased the field against the
    /// record turned a record's address into a step of the body making the
    /// reference, and every pass that scrubbed the field for a row naming no
    /// landing scrubbed the address.
    ///
    /// Not an `Option`, for the reason `Fields` states: nothing resolves this,
    /// the decoder read the bytes the linker wrote the way it read an
    /// immediate. A row that names no address never looks, exactly as a row
    /// carrying no wide immediate never looks at [`Step::mask`].
    pub address: u32,
    /// Whether the linked address is available, including address zero.
    pub address_resolved: bool,
    /// Where this step's jump table begins in the table arena.
    pub table: u32,
    /// How many arms this step's jump table carries.
    pub table_len: u32,
    /// Where this step's wide immediate sits in the mask arena.
    ///
    /// An index and not the value, because the value is one hundred and
    /// twenty-eight bits and four opcodes out of six hundred and eighty-five
    /// carry one; holding it here would cost every other step the space. Which
    /// steps carry one is the registry's answer and not a flag kept beside
    /// this index, so a step whose opcode names no wide immediate is never
    /// read through it and what this holds for one of those is the arena's
    /// length at the moment it was pushed.
    pub mask: u32,
    /// Whether emission still writes this step.
    pub live: bool,
    /// Whether some transfer in this body lands on this step.
    pub landed: bool,
    /// The program counter the guest's own image gave this step.
    ///
    /// This is the counter the guest is written against, not one anything
    /// here assigns: a refusal names the site a guest can be shown, and a
    /// pass that drops the steps around this one does not move it.
    pub pc: u32,
}

impl Step {
    /// Answers whether this step ends the run it sits in.
    #[inline]
    pub const fn closes(&self) -> bool {
        matches!(self.opcode, Opcode::Ret | Opcode::Jump | Opcode::Trap)
    }

    /// Answers whether this step may reach somewhere other than the next one.
    ///
    /// The stepped branch is asked by its **layout** and not by
    /// [`::polyasm_format::transfer::branches`], which names the four layouts
    /// whose whole content is a test and a landing. `SteppedTarget` is not one
    /// of them — it carries an addition as well — so the registry answers `no`
    /// for it, correctly, to the question that function asks.
    ///
    /// The question here is the other one: can this step reach somewhere other
    /// than the next. It can, and a row that carried a landing while this
    /// answered `false` would be a transfer no reachability walk followed and
    /// no pass treated as ending a straight run.
    ///
    /// Dedicated ePipe and runtime lifecycle rows enter host code and return
    /// to the next guest step. They therefore split a straight run like the
    /// generic host call, but [`Self::reads_target`] records independently
    /// that none of them carries a guest landing. Packet observations also
    /// split straight runs: an invalid load can end the entire program, and
    /// boundaries must retain their context identity across mutations. A
    /// range predicate carries a proof tied to its original pointers, so it
    /// also separates the runs even though both outcomes continue. None has
    /// a local landing; valid observations continue at the next step.
    pub const fn transfers(&self) -> bool {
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
    /// Two spellings reach one frame and both are asked here. `XmovFp` and
    /// its three neighbours read the frame pointer, which is the reading a
    /// producer that never names the stack pointer does. A producer that lays
    /// its slots out against the register the ABI names as the stack pointer
    /// reaches the same window with ordinary arithmetic and an ordinary
    /// address, and a body of that shape carries no frame opcode among the
    /// steps that touch it at all.
    ///
    /// Asking only the first spelling is what let a body's reservation be
    /// dropped while its stores still stood at the stack pointer plus a
    /// displacement. The stores then landed above the pointer the entry
    /// seeded, which on the outermost frame is the first byte past the guest
    /// reservation, and the run took a fault there rather than a refusal.
    ///
    /// The bank is read off the registry beside the register, because the
    /// stack pointer is a number in the integer file and the same number in
    /// the floating-point or vector file names something else entirely.
    pub fn reads_frame(&self) -> bool {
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
    /// floats answers for the condition and not for the floats. A slot the
    /// registry leaves unnamed answers nothing and is stepped over, and a slot
    /// the decoder never filled holds [`NO_REGISTER`], which the stack pointer
    /// is not.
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
    /// The **number** is still read off the registry and is not written here.
    /// The schemas used to be one `RegistersTarget(u8)` carrying their own
    /// arity and are now five names, so the arity is no longer a payload to
    /// read; how many registers each of them names is
    /// [`::polyasm_format::bank::banks`]'s answer, exactly as it was.
    ///
    /// **Which** schemas those are is [`crate::schema::Schema`]'s answer and
    /// not a `matches!` here. A `matches!` over a schema falls to `false` for
    /// a schema it failed to name, and falling to `false` here is an entry
    /// answering that it carries no argument at all — a pass reaching past it
    /// would drop the moves and nothing would refuse. That module is one
    /// exhaustive match, so a schema that splits breaks the build there
    /// instead of going quiet here.
    ///
    /// Zero for everything that is not an entry, which is what makes it safe
    /// to ask of any step: no registers named is no move to lose.
    pub const fn call_arguments(&self) -> usize {
        if !crate::schema::schema(self.opcode).enters_a_record {
            return 0;
        }
        ::polyasm_format::bank::banks(self.opcode).named()
    }

    /// Answers whether this step's transfer reads a relative target.
    pub const fn reads_target(&self) -> bool {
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
    /// [`::polyasm_format::answer::answered`] and never counted here. The
    /// image carried the declaration all along and this arena dropped it at
    /// the boundary, which is why a machine reaching a `Ret` had nothing to
    /// read and wrote back everything it held.
    pub answers: Option<u32>,
}

/// Every step, body and byte one opened program carries.
#[derive(Clone, Debug, Default)]
pub struct Bodies {
    bodies: Vec<Body>,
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
    /// Input provenance at original sites; this does not describe later
    /// rewrites.
    #[inline]
    pub fn address_relocations(&self) -> &[AddressRelocation] {
        &self.address_relocations
    }

    /// Opens one container's records into the form the passes read.
    ///
    /// The envelope is read through [`container::decode`] and not by taking
    /// the payload and looking for a section table in it. A container carries
    /// its payload one of two ways: a source-language artifact writes its
    /// domain records ahead of the section table, and only a transitional
    /// artifact with no domain records begins with the table itself. Reading
    /// the table directly could therefore open the second kind and nothing
    /// else, so every guest a real compilation produces was refused here as
    /// `InvalidData` while the emitter, which reads the envelope both ways,
    /// opened the same bytes without complaint. Two readers of one format
    /// disagreed, and the one nothing measured is the one that was wrong.
    ///
    /// It happened a second time, one argument further along. The heap's end
    /// was `None` here, and `None` is a refusal and not a permissive default:
    /// an image carrying either heap boundary record is turned away with
    /// `InvalidModule`, and every guest whose allocator is reached carries
    /// both. So this door refused exactly the images it exists to open, while
    /// the emitter opened the same bytes, for the same shape of reason as the
    /// envelope above.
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
    /// # Why each door reads the refusal it was handed
    ///
    /// The three passes below refuse in some forty places between them and
    /// every one of those refusals carries a source coordinate as a **value**:
    /// [`::polytime_core::portable::error::Error`] holds a
    /// [`::core::panic::Location`] its `Display` writes out, which is the one
    /// thing that says which of the forty answered. That value reached this
    /// door and did not leave it. The envelope was matched with `let Ok(..)
    /// else` and the other two with `?`, and both spellings drop the whole
    /// error: the `else` never binds it, and the `From` that `?` runs answers
    /// `Error::from_kind`, which carries a category and writes nothing. So a
    /// guest that would not open said `invalid data` and named this line,
    /// which is the line that says a door refused and never which refusal it
    /// was — one coordinate replacing another and telling a reader less.
    ///
    /// Each door now reads the refusal it was handed into its own words, so
    /// the upstream coordinate travels in the message the log carries. The
    /// category narrows to `InvalidData` at all three because that is what a
    /// door onto an image answers, and no caller of this reads a kind off it;
    /// what was missing was never the category but the place.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "open_bodies",
        level = tracing::Level::INFO,
        skip(program),
        err(Display),
    ))]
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
                Err(refused) => {
                    bail!(InvalidData, "not a polyasm container: {refused}")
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
            Err(refused) => {
                bail!(InvalidData, "the image will not link: {refused}")
            }
        };
        let decoded = match decode::decode(&linked.functions) {
            Ok(decoded) => decoded,
            Err(refused) => {
                bail!(
                    InvalidData,
                    "the linked bodies will not decode: {refused}"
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
                bail!(InvalidData, "linked body the decoder never named")
            };
            let source = original
                .functions()
                .get(raw.record as usize)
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
                         can name"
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
                let wide_data = original_instruction.opcode() == Opcode::DataAddress
                    && instruction.opcode == Opcode::Xconst64;
                if original_instruction.opcode() != instruction.opcode && !wide_data {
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
        }
        Ok(opened)
    }

    /// Opens a program with no record in it yet.
    ///
    /// What [`crate::analysis::ir`] fills, one record at a time, when a program
    /// arrives as an [`::polyasm_format::ir::PolyasmIr`] and never as
    /// bytes.
    pub(crate) fn empty(named: Opening<'_>) -> Self {
        let Opening { entry, data } = named;
        Self {
            data: data.to_vec(),
            entry,
            ..Default::default()
        }
    }

    /// Answers how many steps this program holds across every body.
    ///
    /// A count, and it refuses rather than saturating:
    /// every step number in this crate is a `u32`, so an arena that outgrew
    /// the numbering would hand back a number naming some other step.
    #[inline]
    pub(crate) fn step_count(&self) -> Result<u32> {
        let Some(count) = u32::try_from_usize(self.steps.len()) else {
            bail!(OutOfMemory, "more steps than the numbering can name")
        };
        Ok(count)
    }

    /// Adds one body, which must name steps this arena holds.
    ///
    /// Refuses at the numbering limit so that [`Bodies::records`] may answer
    /// its count without a fallible conversion: the refusal here is what
    /// proves the length fits, and it is the only place that can prove it.
    ///
    /// Refuses a body that begins at or before the one before it, which is
    /// what [`Bodies::owning`] searches on. Both doors push a body's steps
    /// and then the body, so `first` is the arena's length at the moment the
    /// record was opened and rises with every record — and a search that
    /// rests on that has to be able to say so. This is where it is said: an
    /// order nothing proved is an order a binary search silently reads the
    /// wrong body out of.
    #[inline]
    pub(crate) fn push_body(&mut self, body: Body) -> Result<()> {
        if u32::try_from_usize(self.bodies.len() + 1).is_none() {
            bail!(OutOfMemory, "more records than the numbering can name")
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
            bail!(OutOfMemory, "more name bytes than the numbering can name")
        };
        self.names.extend_from_slice(name.as_bytes());
        Ok(at)
    }

    /// Adds one step to the flat array.
    #[inline]
    pub(crate) fn push_step(&mut self, step: Step) -> Result<()> {
        if u32::try_from_usize(self.steps.len() + 1).is_none() {
            bail!(OutOfMemory, "more steps than the numbering can name")
        }
        self.steps.push(step);
        Ok(())
    }

    /// Adds one step's jump table and answers where it went.
    pub(crate) fn push_table(&mut self, arms: &[Option<u32>]) -> Result<u32> {
        let Some(at) = u32::try_from_usize(self.tables.len()) else {
            bail!(OutOfMemory, "more table arms than the numbering can name")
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
            bail!(OutOfMemory, "more wide immediates than one can name")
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
    pub fn bodies_mut(&mut self) -> &mut [Body] {
        &mut self.bodies
    }

    /// Answers every step, in program counter order.
    #[inline]
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// Answers every step, in program counter order, for a pass.
    #[inline]
    pub fn steps_mut(&mut self) -> &mut [Step] {
        &mut self.steps
    }

    /// Answers one step's jump table, as indices **into the record that holds
    /// it**.
    ///
    /// Record-local and not program-wide, which is the numbering every other
    /// landing in [`::polyasm_format::ir`] is stated in: a transfer's target
    /// and a table's arms are one kind of number, and an arena holding them
    /// in two numberings makes one row carry two. It is also the only
    /// numbering [`Program::at`] can lend, because a row borrows its arms
    /// straight out of this arena and `&self` has nowhere to put rebased
    /// copies.
    ///
    /// A reader that wants the flat index asks [`Bodies::owning`] for the
    /// record's window and rebases through [`program_target`]. That is one
    /// function called at each of them and not the same sum written out
    /// again.
    ///
    /// A step whose recorded span does not sit inside the arena answers no
    /// arms rather than reaching past it: the span is written by
    /// [`Bodies::push_table`] and read back here, and a table that names
    /// arms nothing wrote is a switch with no cases, not a fault.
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
    /// Zero is a wide immediate a shuffle can name, so zero cannot also be
    /// the word for a row that names no wide immediate at all. Both absences
    /// answer `None` and they are one statement to a reader: a step whose
    /// opcode the registry says carries none, and a step whose recorded index
    /// fell outside the arena, are each a step with no wide immediate to
    /// give. The second is refused rather than reached past for the reason
    /// [`Bodies::table`] answers no arms — the span is this crate's own.
    ///
    /// A caller that needs one asks and is answered, and a caller handed
    /// `None` for a row whose schema names a wide constant refuses there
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
    /// A search over the bodies and not arithmetic on the index, because
    /// nothing here says the arena is covered without gaps and a body whose
    /// extent outran the arena covers no step at all. A step no body claims
    /// answers `None`, and every reader of a record-local landing is then
    /// refusing rather than rebasing against whichever record happened to be
    /// first.
    ///
    /// A binary search and not a walk, because [`Bodies::live_within`] asks
    /// this of every transfer of every body and a walk over five thousand
    /// records at each of them is the pass rather than a step in it. What
    /// makes the search legal is the refusal in [`Bodies::push_body`]: bodies
    /// rise by `first`, and a search resting on an order nothing proved reads
    /// the wrong record out of a arena that arrived some other way.
    ///
    /// The containment is still tested after the search. `partition_point`
    /// answers the last record beginning at or before the index, which is the
    /// only candidate; whether the index is inside its extent is a second
    /// question, and a record whose extent ended earlier holds nothing here.
    #[inline]
    pub fn owning(&self, index: u32) -> Option<Window> {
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
    /// The extent is proven here, once for the body, so a pass that walks it
    /// reads a slice whose length is its own and indexes nothing. A pass that
    /// read the arena per step would test the same extent again on every step
    /// of every body, and this is a compiled path.
    #[inline]
    pub fn window(&self, body: &Body) -> &[Step] {
        self.steps.get(Self::range(body)).unwrap_or_default()
    }

    /// Answers the steps one body owns, for a pass that rewrites them.
    ///
    /// The mutable half of [`Self::window`], proving the extent once for the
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
    /// [`Rewritten`] rather than an opcode and registers.** This replaced two
    /// fields and left `immediate` and `aux` holding whatever the row being
    /// overwritten had put there, which is a step claiming to be one row while
    /// carrying another's comparand. It survived because the one pass that
    /// rewrote a branch could only reach the fourteen spellings that compare
    /// two registers and read no immediate at all — so the gap was invisible
    /// for exactly as long as a hand-written table kept the other thirty-two
    /// out of reach. A row is its operands; handing over half of them is
    /// handing over a different row.
    pub fn rewrite(&mut self, named: &Rewriting) {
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
    /// `None` where `index` names no step, where no record claims it, or
    /// where every step from it to the end of its record is dead. Takes and
    /// answers an `Option` so that a caller threading one target into another
    /// never has to invent a spelling for the absent case.
    ///
    /// **The bound is the whole of it.** This walked the flat array, so a
    /// transfer whose landing and every step after it in its own record were
    /// dropped resolved to the first live step of *the next record* — and
    /// [`crate::analysis::passes::thread_jumps`] then wrote that back as the
    /// transfer's target. A jump may not leave the body it sits in, so the
    /// arena held a transfer that no reading of it can be right about: the
    /// walk resolves a landing against the ordinals of the body it is
    /// directing and finds none, and the trait states a landing within a
    /// record and has no number for one outside.
    ///
    /// It was invisible for as long as the door that reads the arena back
    /// answered `None` for the whole row. It is visible now because that door
    /// refuses one row rather than answering nothing, which is what a refusal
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
    /// The body is found by the **range** the target sits inside and never by
    /// matching a first step, and then the target is held against that body's
    /// first *live* step. Both halves are needed and each covers what the
    /// other cannot: a body whose own first step a pass dropped is entered at
    /// the first step that survived, so matching `first` answers nothing for
    /// it; and an empty body's first live step is the next body's, so
    /// matching on the live step alone answers whichever body the search
    /// reached first.
    ///
    /// It stands here and not beside either caller because it had two
    /// readings. The walk read it this way and the door that answers
    /// [`::polyasm_format::ir::Program::callee`] read it by matching `first`,
    /// so a call that a pass had retargeted onto the first surviving step of
    /// its callee was a call the walk directed and the door refused — one
    /// program, one call, two answers.
    ///
    /// A step that is no direct call is the caller's question and not this
    /// one's: this answers where a call goes, and asking it of a row that
    /// makes no call is asking the wrong thing.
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
/// It stands here, beside the arena, and not beside the one door that used to
/// rebase: the flat numbering is this file's, and a jump table's arms are
/// held record-local, so the two readings are what every reader of a landing
/// goes through and not one module's private arithmetic.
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
/// Anything that cannot be rebased answers `None`: no index at all, one below
/// the record's start, or one at or past its last step. Those are the same
/// three refusals `polytime-core` makes when it builds its own view of a
/// program, and the two have to agree or one program read two ways would
/// disagree with itself.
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
/// so every accepted effective distance fits the existing operand contract.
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
/// A whole row and not an opcode beside some registers, for the reason
/// [`Rewritten`] states: half a row handed over is a different row.
#[derive(Copy, Clone, Debug)]
pub struct Rewriting {
    /// Which step of the arena is rewritten.
    pub index: usize,
    /// The row it becomes.
    pub into: Rewritten,
}

/// One step index, and the record's span it is rebased against.
///
/// Both [`local_target`] and [`program_target`] read exactly this, and both
/// took it as an `Option<u32>` beside a [`Window`]. Named, a caller cannot
/// hand one record's window to another record's index without writing the
/// wrong field, and the direction the rebasing goes is the function's name
/// rather than something the argument order has to carry.
#[derive(Copy, Clone, Debug)]
pub struct Rebasing {
    /// The index being rebased, absent where nothing resolved one.
    pub index: Option<u32>,
    /// The span of the record it is rebased against.
    pub window: Window,
}
