//! The one form every pass in this crate reads and rewrites.
//!
//! A program arrives as container bytes and is opened exactly once: linked so
//! that every record has a program counter, then decoded so that every
//! transfer names an instruction rather than an address. What the passes see
//! is one flat array of steps and one array of bodies naming ranges over it,
//! so a rewrite is an index assignment and nothing is moved until emission.

extern crate alloc;

use alloc::vec::Vec;

use ::polyasm_format::{container, executable::Opcode};
use ::polytime_core::Result;
use ::polytime_portable::portable::{decode, link};
use ::wasm_direct_core::error::bail;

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
    /// An `Option` rather than a reserved index because a pass that rewrites
    /// a target computes it, and one addition on a reserved index would hand
    /// back a real step number the emitter would then jump to.
    pub target: Option<u32>,
    /// Where this step's jump table begins in the table arena.
    pub table: u32,
    /// How many arms this step's jump table carries.
    pub table_len: u32,
    /// Whether emission still writes this step.
    pub live: bool,
    /// Whether some transfer in this body lands on this step.
    pub landed: bool,
    /// The program counter the guest's own image gave this step.
    ///
    /// This is the counter the guest was written against, not one anything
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
    pub const fn reads_frame(&self) -> bool {
        matches!(
            self.opcode,
            Opcode::XmovFp
                | Opcode::XmovLr
                | Opcode::PushFrameSave
                | Opcode::PopFrameRestore
        )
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
    /// Whether this body's frame was dropped.
    pub frame_elided: bool,
}

/// Every step, body and byte one opened program carries.
#[derive(Clone, Debug, Default)]
pub struct Bodies {
    bodies: Vec<Body>,
    data: Vec<u8>,
    names: Vec<u8>,
    steps: Vec<Step>,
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
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "open_bodies",
        level = tracing::Level::INFO,
        skip(program),
        err(Display),
    ))]
    pub fn open(program: &[u8]) -> Result<Self> {
        let Ok(view) = container::decode_container(program) else {
            bail!(InvalidData, "not a polyasm container")
        };
        let Ok(sections) = container::decode_sections(view.payload()) else {
            bail!(InvalidData, "container carries no section table")
        };
        let linked = link::link(&sections, view.header())?;
        let decoded = decode::decode(&linked.functions)?;
        let mut opened = Self {
            data: linked.data.clone(),
            entry: match view.header().entry() {
                container::NO_ENTRY => None,
                entry => Some(entry),
            },
            ..Default::default()
        };
        for raw in &linked.functions {
            let Some(function) = decoded.function_by_record(raw.record) else {
                bail!(InvalidData, "linked body the decoder never named")
            };
            let first = opened.steps.len() as u32;
            let name = opened.names.len() as u32;
            opened.names.extend_from_slice(raw.name.as_bytes());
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
                let table = opened.tables.len() as u32;
                opened
                    .tables
                    .extend(instruction.targets.iter().copied().map(Some));
                opened.steps.push(Step {
                    opcode: instruction.opcode,
                    regs: instruction.regs,
                    immediate: instruction.immediate,
                    aux: instruction.aux,
                    target: instruction.target_index,
                    table,
                    table_len: instruction.targets.len() as u32,
                    live: true,
                    landed: false,
                    pc: instruction.pc,
                });
            }
            if opened.steps.len() as u32 == first {
                bail!(InvalidData, "a defined record carries no step at all")
            }
            opened.bodies.push(Body {
                record: raw.record,
                name,
                name_len: raw.name.len() as u32,
                first,
                count: opened.steps.len() as u32 - first,
                pc: raw.start,
                code_size: raw.code_size,
                frame_elided: false,
            });
        }
        Ok(opened)
    }

    /// Opens a program with no record in it yet.
    ///
    /// What [`crate::ir`] fills, one record at a time, when a program arrives
    /// as an [`::polyasm_format::ir::PolyasmIr`] rather than as bytes.
    pub(crate) fn empty(entry: Option<u32>, data: &[u8]) -> Self {
        Self {
            data: data.to_vec(),
            entry,
            ..Default::default()
        }
    }

    /// Answers how many steps this program holds across every body.
    #[inline]
    pub(crate) fn step_count(&self) -> u32 {
        self.steps.len() as u32
    }

    /// Adds one body, which must name steps already added.
    #[inline]
    pub(crate) fn push_body(&mut self, body: Body) {
        self.bodies.push(body);
    }

    /// Adds one body's name and answers where it went.
    pub(crate) fn push_name(&mut self, name: &str) -> u32 {
        let at = self.names.len() as u32;
        self.names.extend_from_slice(name.as_bytes());
        at
    }

    /// Adds one step to the flat array.
    #[inline]
    pub(crate) fn push_step(&mut self, step: Step) {
        self.steps.push(step);
    }

    /// Adds one step's jump table and answers where it went.
    pub(crate) fn push_table(&mut self, arms: &[Option<u32>]) -> u32 {
        let at = self.tables.len() as u32;
        self.tables.extend_from_slice(arms);
        at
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
    #[inline]
    pub fn table(&self, step: &Step) -> &[Option<u32>] {
        let start = step.table as usize;
        &self.tables[start..start + step.table_len as usize]
    }

    /// Answers one body's name.
    #[inline]
    pub fn name(&self, body: &Body) -> &[u8] {
        let start = body.name as usize;
        &self.names[start..start + body.name_len as usize]
    }

    /// Answers the range of steps one body covers.
    #[inline]
    pub fn range(body: &Body) -> ::core::ops::Range<usize> {
        body.first as usize..(body.first + body.count) as usize
    }

    /// Replaces one step's instruction and registers.
    ///
    /// A step is what it is decoded as and nothing else. There is no wire
    /// form kept beside it: the bytes a record arrived as are read once, in
    /// [`Self::open`], and a pass that rewrites a step has nothing left to
    /// keep in step with. Anything that needs bytes again encodes them from
    /// the step, because a copy of the operands would go stale the first
    /// time a pass moved a transfer -- which is what it used to do.
    pub fn rewrite(&mut self, index: usize, opcode: Opcode, regs: [u8; 6]) {
        let step = &mut self.steps[index];
        step.opcode = opcode;
        step.regs = regs;
    }

    /// Answers the first live step at or after `index`, or `None` where the
    /// walk runs off the end or where `index` itself names no step.
    ///
    /// Takes and answers an `Option` so that a caller threading one target
    /// into another never has to invent a spelling for the absent case.
    pub fn live_at(&self, index: Option<u32>) -> Option<u32> {
        let mut cursor = index? as usize;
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
        for index in 0..self.steps.len() {
            let step = &self.steps[index];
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
            if let Some(step) = self.steps.get_mut(landing as usize) {
                step.landed = true;
            }
        }
    }
}
