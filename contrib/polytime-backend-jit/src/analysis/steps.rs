//! The one form every pass in this crate reads and rewrites.
//!
//! A program arrives as container bytes and is opened exactly once: linked so
//! that every record has a program counter, then decoded so that every
//! transfer names an instruction and never an address. What the passes see
//! is one flat array of steps and one array of bodies naming ranges over it,
//! so a rewrite is an index assignment and nothing is moved until emission.

extern crate alloc;

use alloc::vec::Vec;

use ::polyasm_format::bank::Bank;
use ::polyasm_format::executable::{Opcode, STACK_POINTER};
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
fn carries_mask(opcode: Opcode) -> bool {
    matches!(
        opcode.operand_layout(),
        ::polyasm_format::executable::OperandLayout::RegisterU128
            | ::polyasm_format::executable::OperandLayout::ThreeRegistersU128
    )
}

/// One decoded instruction in the form the passes rewrite.
#[derive(Clone, Debug)]
pub struct Step {
    /// The named instruction this step performs.
    pub opcode: Opcode,
    /// The registers the operand schema named, in schema order.
    pub regs: [u8; 6],
    /// The signed immediate the operand schema named.
    pub immediate: i64,
    /// The unsigned immediate the operand schema named.
    pub aux: u32,
    /// Index of the step this transfer names, absent where this step names
    /// no transfer or where the decoder could not resolve one.
    ///
    /// An `Option`, because a pass that rewrites
    /// a target computes it, and one addition on a reserved index would hand
    /// back a real step number the emitter would then jump to.
    pub target: Option<u32>,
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
        matches!(
            self.opcode,
            Opcode::Ret | Opcode::Jump | Opcode::XJump | Opcode::Trap
        )
    }

    /// Answers whether this step may reach somewhere other than the next one.
    pub const fn transfers(&self) -> bool {
        matches!(
            self.opcode,
            Opcode::Jump | Opcode::XJump | Opcode::BrTable32
        ) || self.branches()
            || self.calls()
    }

    /// Answers whether this step branches on a condition.
    pub const fn branches(&self) -> bool {
        let tag = self.opcode.tag();
        tag >= Opcode::BrIf.tag() && tag <= Opcode::BrIfXugteq64U32.tag()
    }

    /// Answers whether this step enters another body.
    pub const fn calls(&self) -> bool {
        matches!(
            self.opcode,
            Opcode::Call
                | Opcode::Call1
                | Opcode::Call2
                | Opcode::Call3
                | Opcode::Call4
                | Opcode::CallIndirect
                | Opcode::CallIndirectHost
        )
    }

    /// Answers whether this step is one of the four frame instructions.
    pub const fn frames(&self) -> bool {
        matches!(
            self.opcode,
            Opcode::PushFrame
                | Opcode::PopFrame
                | Opcode::StackAlloc32
                | Opcode::StackFree32
        )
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
                    && usize::from(*register) == STACK_POINTER
            })
    }

    /// Answers how many argument registers this step's entry carries.
    ///
    /// PolyASM spells an entry that moves registers as its own opcode, and the
    /// count rides in the operand schema. A pass that reaches past an entry,
    /// or drops one, drops that move with it, so the count is what says
    /// whether reaching past is a saving or a lost argument. It is read off
    /// the registry rather than matched against a list of `Call1` through
    /// `Call4` here, so a fifth spelling is carried without a word.
    ///
    /// Zero for everything that is not an entry naming registers, which is
    /// what makes it safe to ask of any step: no registers named is no move
    /// to lose.
    pub const fn call_arguments(&self) -> u8 {
        match self.opcode.operand_layout() {
            ::polyasm_format::executable::OperandLayout::RegistersTarget(
                named,
            ) => named,
            _ => 0,
        }
    }

    /// Answers whether this step's transfer reads a relative target.
    pub const fn reads_target(&self) -> bool {
        self.transfers()
            && !matches!(
                self.opcode,
                Opcode::XJump
                    | Opcode::CallIndirect
                    | Opcode::CallIndirectHost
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
}

/// Every step, body and byte one opened program carries.
#[derive(Clone, Debug, Default)]
pub struct Bodies {
    bodies: Vec<Body>,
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
    /// The end is not this reader's to invent and not the image's to state.
    /// It belongs to whoever lends the memory, which is the host this run
    /// stands on, and [`::polytime_core::geometry::stack_base`] is that host
    /// answering: the lowest guest address the private stack occupies, which
    /// is where the linear extent ends. Nothing here reads the header's own
    /// claim about how much memory it wants, and nothing here names a size.
    /// The emitter that opens the same bytes the other way is handed the same
    /// call, so the two doors link one image against one boundary.
    ///
    /// A host that lends nothing answers nothing, and an image that carries no
    /// boundary record is placed the same either way, so a program with no
    /// allocator opens exactly as it did.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "open_bodies",
        level = tracing::Level::INFO,
        skip(program),
        err(Display),
    ))]
    pub fn open(program: &[u8]) -> Result<Self> {
        let Ok(container::ExecutableContainer { header, sections }) =
            container::decode(program)
        else {
            bail!(InvalidData, "not a polyasm container")
        };
        let linked = link::link(
            &sections,
            header,
            ::polytime_core::geometry::stack_base(),
        )?;
        let decoded = decode::decode(&linked.functions)?;
        let mut opened = Self {
            data: linked.data.clone(),
            entry: header.entry(),
            ..Default::default()
        };
        for raw in &linked.functions {
            let Some(function) = decoded.function_by_record(raw.record) else {
                bail!(InvalidData, "linked body the decoder never named")
            };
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
                let arms: Vec<Option<u32>> =
                    instruction.targets.iter().copied().map(Some).collect();
                let Some(table_len) = u32::try_from_usize(arms.len()) else {
                    bail!(
                        OutOfMemory,
                        "a jump table carries more arms than the numbering \
                         can name"
                    )
                };
                let table = opened.push_table(&arms)?;
                let mask =
                    opened.push_mask(instruction.opcode, instruction.mask)?;
                opened.push_step(Step {
                    opcode: instruction.opcode,
                    regs: instruction.regs,
                    immediate: instruction.immediate,
                    aux: instruction.aux,
                    target: instruction.target_index,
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
            })?;
        }
        Ok(opened)
    }

    /// Opens a program with no record in it yet.
    ///
    /// What [`crate::analysis::ir`] fills, one record at a time, when a program
    /// arrives as an [`::polyasm_format::ir::PolyasmIr`] and never as
    /// bytes.
    pub(crate) fn empty(entry: Option<u32>, data: &[u8]) -> Self {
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
    #[inline]
    pub(crate) fn push_body(&mut self, body: Body) -> Result<()> {
        if u32::try_from_usize(self.bodies.len() + 1).is_none() {
            bail!(OutOfMemory, "more records than the numbering can name")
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
    pub(crate) fn push_mask(
        &mut self,
        opcode: Opcode,
        value: u128,
    ) -> Result<u32> {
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

    /// Answers one step's jump table, as step indices.
    ///
    /// A step whose recorded span does not sit inside the arena answers no
    /// arms rather than reaching past it: the span is written by
    /// [`Bodies::push_table`] and read back here, and a table that names
    /// arms nothing wrote is a switch with no cases, not a fault.
    #[inline]
    pub fn table(&self, step: &Step) -> &[Option<u32>] {
        let start = step.table.to_usize();
        self.tables
            .get(start..start + step.table_len.to_usize())
            .unwrap_or_default()
    }

    /// Answers the wide immediate one step carries.
    ///
    /// Zero for a step whose opcode names none, and that is not a default
    /// standing in for an absent value: the registry says which three rows
    /// carry one, so a step that is asked and answers zero has been asked the
    /// wrong question. A shuffle whose index fell outside the arena answers
    /// zero for the reason [`Bodies::table`] answers no arms: the span is this
    /// crate's own.
    #[inline]
    pub fn mask_of(&self, step: &Step) -> u128 {
        if !carries_mask(step.opcode) {
            return 0;
        }
        self.masks.get(step.mask.to_usize()).copied().unwrap_or(0)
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

    /// Replaces one step's instruction and registers.
    ///
    /// A step is what it is decoded as and nothing else. There is no wire form
    /// kept beside it: the bytes a record arrived as are read once, in
    /// [`Self::open`], and a pass that rewrites a step has nothing left to keep
    /// in step with. Anything that needs bytes again encodes them from the
    /// step, because a copy of the operands would go stale the first time a
    /// pass moved a transfer, which an earlier pass did.
    pub fn rewrite(&mut self, index: usize, opcode: Opcode, regs: [u8; 6]) {
        let Some(step) = self.steps.get_mut(index) else {
            return;
        };
        step.opcode = opcode;
        step.regs = regs;
    }

    /// Answers the first live step at or after `index`, or `None` where the
    /// walk runs off the end or where `index` itself names no step.
    ///
    /// Takes and answers an `Option` so that a caller threading one target
    /// into another never has to invent a spelling for the absent case.
    pub fn live_at(&self, index: Option<u32>) -> Option<u32> {
        let mut cursor = index?.to_usize();
        while let Some(step) = self.steps.get(cursor) {
            if step.live {
                return u32::try_from(cursor).ok();
            }
            cursor += 1;
        }
        None
    }

    /// Marks every step some transfer in the program lands on.
    pub fn mark_landings(&mut self) {
        for step in &mut self.steps {
            step.landed = false;
        }
        let mut landings = Vec::new();
        for step in &self.steps {
            if !step.live {
                continue;
            }
            if let Some(target) = step.target {
                landings.push(target);
            }
            for arm in self.table(step).iter().flatten() {
                landings.push(*arm);
            }
        }
        for body in &self.bodies {
            landings.push(body.first);
        }
        for landing in landings {
            if let Some(step) = self.steps.get_mut(landing.to_usize()) {
                step.landed = true;
            }
        }
    }
}
