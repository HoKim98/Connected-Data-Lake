//! The machine that compiles a record into host instructions.
//!
//! Handed over from `contrib/polytime-backend-jit`, where the register cache
//! and the entry contract below were that backend's `src/lower.rs` and its
//! `src/image.rs`, and the assembler was its `src/encode.rs`. Emission was
//! ruled to be the machine's work rather than a backend's, so they live here;
//! what the backend kept is the decision of which records to open and when.
//!
//! What a body is entered with is fixed, and every part of it is chosen so a
//! body that enters nothing needs no prologue at all:
//!
//! * the guest register file is entered through `rdi`,
//! * the guest linear memory through `rsi`,
//! * a status is answered in `eax`,
//! * every host register a guest register is held in is caller-saved, so a body
//!   owes its caller nothing and never has to save one,
//! * a host operation is reached through a pointer the file carries, at the
//!   slot [`NativeMachineOptions::host_dispatch_slot`] names, because it is the
//!   one address that is not known when the body is emitted.
//!
//! A guest register is held in a host register only for as long as one
//! straight run lasts. A landing, a transfer or an entry into anything ends
//! the run and writes every held register back, which is what makes a second
//! read of a guest register inside one run cost nothing.

use ::polyasm_format::executable::Opcode;
use ::polytime_core::{Result, capability::Capabilities, environment::Environment, machine::Machine};
use ::wasm_direct_core::error::{bail, error};

use crate::{
    consts::FLOOR,
    encode::{Assembler, Condition, Entry, HELD, Kind, SCRATCH, Width},
    options::NativeMachineOptions,
};

/// Answers the width and signedness one load or store tag carries.
///
/// The two register-plus-offset families are answered; the guarded ones carry
/// their address as one packed immediate and are refused rather than guessed
/// at. Every bound is read off the tags [`Opcode`] names, so no number of the
/// wire format is restated here.
pub fn access(opcode: Opcode) -> Option<(bool, Width)> {
    let tag = opcode.tag();
    let first = Opcode::XLoad8U32O32.tag();
    let last = Opcode::XLoad8U32G32.tag();
    if tag < first || tag >= last {
        return None;
    }
    let local = (tag - first) % 10;
    let bytes = match local {
        0 | 1 | 6 => 1,
        2 | 3 | 7 => 2,
        4 | 8 => 4,
        _ => 8,
    };
    Some((
        local < 6,
        Width {
            bytes,
            signed: local == 1 || local == 3,
        },
    ))
}

/// Answers the comparison one branch tag carries.
///
/// The answer names the condition, whether a second register is read, and
/// whether a constant is compared against.
pub fn comparison(opcode: Opcode) -> Option<(Condition, bool, bool)> {
    Some(match opcode {
        Opcode::BrIf => (Condition::NotZero, false, false),
        Opcode::BrIfNot => (Condition::Zero, false, false),
        Opcode::BrIfXeq32 | Opcode::BrIfXeq64 => (Condition::Zero, true, false),
        Opcode::BrIfXneq32 | Opcode::BrIfXneq64 => {
            (Condition::NotZero, true, false)
        }
        Opcode::BrIfXult32 | Opcode::BrIfXult64 => {
            (Condition::Below, true, false)
        }
        Opcode::BrIfXulteq32 | Opcode::BrIfXulteq64 => {
            (Condition::BelowOrEqual, true, false)
        }
        Opcode::BrIfXslt32 | Opcode::BrIfXslt64 => {
            (Condition::Less, true, false)
        }
        Opcode::BrIfXslteq32 | Opcode::BrIfXslteq64 => {
            (Condition::LessOrEqual, true, false)
        }
        Opcode::BrIfXeq32I32 | Opcode::BrIfXeq64I32 => {
            (Condition::Zero, false, true)
        }
        Opcode::BrIfXneq32I32 | Opcode::BrIfXneq64I32 => {
            (Condition::NotZero, false, true)
        }
        Opcode::BrIfXult32U32 | Opcode::BrIfXult64U32 => {
            (Condition::Below, false, true)
        }
        Opcode::BrIfXslt32I32 | Opcode::BrIfXslt64I32 => {
            (Condition::Less, false, true)
        }
        _ => return None,
    })
}

/// One guest register a host register is currently standing for.
///
/// The two facts travel together because neither means anything without the
/// other: a slot that holds nothing has nothing to write back, so the whole
/// pair is one [`Option`] rather than a value beside a flag.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Held {
    /// Whether the host register was written since it was loaded.
    dirty: bool,

    /// The guest register the host register stands for.
    guest: u8,
}

/// The host registers a guest register is held in, while a run lasts.
#[derive(Copy, Clone, Debug)]
struct Cache {
    held: usize,
    next: usize,
    slots: [Option<Held>; HELD.len()],
}

impl Cache {
    /// Clamps the requested width into what this host can actually hold.
    ///
    /// Below `FLOOR` the cache cannot spell a three-operand step at all, so a
    /// machine that answered fewer is held to three rather than being allowed
    /// to refuse almost every step. Above [`HELD`]'s length there are no
    /// more host registers to give, so the request is truncated instead of
    /// indexing past the table. Both clamps are silent because neither is a
    /// caller error: the capability answer is a statement about a machine,
    /// not a request this code could grant.
    const fn new(held: usize) -> Self {
        Self {
            held: if held < FLOOR {
                FLOOR
            } else if held > HELD.len() {
                HELD.len()
            } else {
                held
            },
            next: 0,
            slots: [None; HELD.len()],
        }
    }

    /// Answers the host register one cache slot stands for.
    ///
    /// The table is a fixed array and every slot this cache names is inside
    /// it, so a slot past its end is a refusal rather than a trap.
    fn host(slot: usize) -> Result<u8> {
        HELD.get(slot)
            .copied()
            .ok_or_else(|| error!(StorageFull, "no host register holds {slot}"))
    }

    /// Answers one cache slot for writing.
    fn slot_mut(&mut self, slot: usize) -> Result<&mut Option<Held>> {
        self.slots
            .get_mut(slot)
            .ok_or_else(|| error!(StorageFull, "this cache has no slot {slot}"))
    }

    /// Finds which host register currently holds a guest register.
    ///
    /// A linear scan over at most [`HELD`]'s length entries, not a map: the
    /// table is six wide, so the scan is shorter than a hash and it runs on
    /// the emission path for every operand of every step.
    ///
    /// The search is bounded by `held` rather than by the array, so slots the
    /// capabilities excluded are never found and therefore never allocated.
    #[inline]
    fn slot_of(&self, guest: u8) -> Option<usize> {
        self.slots
            .get(..self.held)?
            .iter()
            .position(|slot| slot.is_some_and(|held| held.guest == guest))
    }

    /// Finds a slot for a guest register, evicting one if it must.
    ///
    /// A free slot is taken first, because taking one costs no store. Otherwise
    /// the eviction is round-robin from `next` rather than least-recently-used:
    /// a single step touches at most three registers, so recency carries
    /// almost no information here while the counter costs one add.
    ///
    /// `pinned` is a bit set of slots the step in progress is still reading,
    /// and nothing pinned is evicted -- evicting an operand would spill the
    /// value the step was about to use. When every slot is pinned at once
    /// the emission fails rather than spilling something live, which is why
    /// `FLOOR` is three.
    fn allocate(
        &mut self,
        pinned: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<usize> {
        let free = (0..self.held).find(|slot| {
            self.slots.get(*slot).is_some_and(Option::is_none)
                && pinned & (1 << slot) == 0
        });
        if let Some(slot) = free {
            return Ok(slot);
        }
        for _ in 0..self.held {
            let slot = self.next % self.held;
            self.next = self.next.wrapping_add(1) % self.held;
            if pinned & (1 << slot) != 0 {
                continue;
            }
            let host = Self::host(slot)?;
            let taken = self.slot_mut(slot)?.take();
            if let Some(held) = taken
                && held.dirty
            {
                assembler.file_store(host, held.guest)?;
            }
            return Ok(slot);
        }
        bail!(StorageFull, "every held register is pinned at once")
    }

    /// Gets a guest register into a host one for reading, loading it if it is
    /// not already held.
    ///
    /// Answers the pin bit alongside the host register, so the caller can pass
    /// it to the next `read` or `write` of the same step and stop it
    /// evicting what was just loaded. A freshly loaded slot is marked
    /// clean: it matches the file, so a later eviction has nothing to write
    /// back.
    fn read(
        &mut self,
        guest: u8,
        pinned: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<(u8, u32)> {
        if let Some(slot) = self.slot_of(guest) {
            return Ok((Self::host(slot)?, 1 << slot));
        }
        let slot = self.allocate(pinned, assembler)?;
        let host = Self::host(slot)?;
        assembler.file_load(host, guest)?;
        *self.slot_mut(slot)? = Some(Held {
            dirty: false,
            guest,
        });
        Ok((host, 1 << slot))
    }

    /// Gets a host register to write a guest register into.
    ///
    /// No load is emitted even when the slot is fresh, because the step is
    /// about to overwrite the whole register. The slot is marked dirty
    /// either way, which is what makes the eventual spill write it back.
    fn write(
        &mut self,
        guest: u8,
        pinned: u32,
        assembler: &mut Assembler<'_>,
    ) -> Result<u8> {
        let slot = match self.slot_of(guest) {
            Some(slot) => slot,
            None => self.allocate(pinned, assembler)?,
        };
        *self.slot_mut(slot)? = Some(Held { dirty: true, guest });
        Self::host(slot)
    }

    /// Writes every dirty slot back to the register file and empties the cache.
    ///
    /// Called wherever control can arrive from somewhere else -- a label, a
    /// branch, a call, a return. Holding a guest register in a host one is
    /// only sound while the emitter knows every path that reaches the next
    /// instruction, and at those points it does not.
    ///
    /// Clean slots are dropped without a store, so a body that only reads a
    /// register pays nothing at the spill.
    fn spill(&mut self, assembler: &mut Assembler<'_>) -> Result<()> {
        for (slot, host) in HELD.iter().enumerate().take(self.held) {
            let taken = self.slots.get_mut(slot).and_then(Option::take);
            if let Some(held) = taken
                && held.dirty
            {
                assembler.file_store(*host, held.guest)?;
            }
        }
        Ok(())
    }
}

/// Where one record's emitted code and map sit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Placed {
    /// The record number this body was given.
    pub record: u32,
    /// Where this body's code begins.
    pub code: u32,
    /// How many bytes this body's code occupies.
    pub code_len: u32,
    /// Where this body's map begins.
    pub map: u32,
    /// How many instructions this body's map names.
    pub map_len: u32,
    /// How many directed steps this body was emitted from.
    pub steps: u32,
    /// Whether this body was emitted standing in a frame.
    pub frame: bool,
}

impl Placed {
    /// The slot a record table holds before anything was placed in it.
    pub const EMPTY: Self = Self {
        record: u32::MAX,
        code: 0,
        code_len: 0,
        map: 0,
        map_len: 0,
        steps: 0,
        frame: false,
    };
}

/// One entry into a record whose address was not known when it was written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// Which instruction carries the distance.
    pub entry: u32,
    /// Which record it enters.
    pub record: u32,
}

impl Pending {
    /// The slot a pending table holds before anything is pending in it.
    pub const EMPTY: Self = Self {
        entry: u32::MAX,
        record: 0,
    };
}

/// A machine that turns directives into the instructions this host runs.
#[derive(Debug)]
pub struct NativeMachine<'a, const REGISTERS: usize> {
    assembler: Assembler<'a>,
    cache: Cache,
    capabilities: Capabilities,
    frame: bool,
    linear: &'a mut [u8],
    open: Option<(u32, u32, u32)>,
    options: NativeMachineOptions,
    pending: &'a mut [Pending],
    pending_len: usize,
    placed: &'a mut [Placed],
    placed_len: usize,
    registers: [u64; REGISTERS],
    standing: bool,
    steps: u32,
}

impl<'a, const REGISTERS: usize> NativeMachine<'a, REGISTERS> {
    /// Lends this machine every slice it writes into.
    ///
    /// Nothing here is grown, so a caller that has no heap sizes each slice
    /// from what a backend answered it would ask for.
    pub fn new(
        options: NativeMachineOptions,
        capabilities: Capabilities,
        code: &'a mut [u8],
        map: &'a mut [Entry],
        placed: &'a mut [Placed],
        pending: &'a mut [Pending],
        linear: &'a mut [u8],
    ) -> Self {
        let held = capabilities.held_registers as usize;
        Self {
            assembler: Assembler::new(code, map),
            cache: Cache::new(if held == 0 { HELD.len() } else { held }),
            capabilities,
            frame: false,
            linear,
            open: None,
            options,
            pending,
            pending_len: 0,
            placed,
            placed_len: 0,
            registers: [0; REGISTERS],
            standing: false,
            steps: 0,
        }
    }

    /// Answers every instruction written so far.
    #[inline]
    pub fn code(&self) -> &[u8] {
        self.assembler.code()
    }

    /// Answers the map of what was written so far.
    #[inline]
    pub fn map(&self) -> &[Entry] {
        self.assembler.map()
    }

    /// Answers every record that was emitted.
    #[inline]
    pub fn placed(&self) -> &[Placed] {
        self.placed.get(..self.placed_len).unwrap_or_default()
    }

    /// Answers where one record was placed.
    #[inline]
    pub fn record(&self, record: u32) -> Option<&Placed> {
        self.placed().iter().find(|placed| placed.record == record)
    }

    /// Answers one record's instructions.
    #[inline]
    pub fn instructions(&self, record: u32) -> Option<&[Entry]> {
        let placed = self.record(record)?;
        let first = placed.map as usize;
        self.map().get(first..first + placed.map_len as usize)
    }

    /// Answers one record's code.
    #[inline]
    pub fn body(&self, record: u32) -> Option<&[u8]> {
        let placed = self.record(record)?;
        let first = placed.code as usize;
        self.code().get(first..first + placed.code_len as usize)
    }

    /// Writes the distance into every entry that was waiting for a record.
    ///
    /// A body may enter one that had not been emitted when it was written, so
    /// this is what a caller runs once every record it wanted is closed.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "native_link",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    pub fn link(&mut self) -> Result<usize> {
        for index in 0..self.pending_len {
            let Some(pending) = self.pending.get(index).copied() else {
                bail!(NotFound, "the pending table has no entry {index}")
            };
            let Some(placed) = self
                .placed
                .get(..self.placed_len)
                .and_then(|placed| {
                    placed.iter().find(|placed| placed.record == pending.record)
                })
            else {
                bail!(
                    NotFound,
                    "a body enters a record nothing was emitted for"
                )
            };
            let target = i64::from(placed.code);
            let Some(entry) = usize::try_from(pending.entry)
                .ok()
                .and_then(|entry| self.assembler.map().get(entry).copied())
            else {
                bail!(NotFound, "a body enters through no written instruction")
            };
            let after = i64::from(entry.offset) + i64::from(entry.length);
            let Ok(distance) = i32::try_from(target - after) else {
                bail!(InvalidData, "a body reaches further than a call can")
            };
            self.assembler.resolve(pending.entry, distance)?;
        }
        let linked = self.pending_len;
        self.pending_len = 0;
        Ok(linked)
    }

    /// Marks the assembler's next instructions as belonging to the next
    /// directed step.
    ///
    /// The step ordinal is what a jump or a branch names, so the map has to
    /// record which instructions each one produced; a program counter would
    /// not do, because one directive becomes several instructions here.
    #[inline]
    fn step(&mut self) {
        self.assembler.stepping(self.steps);
        self.steps += 1;
    }

    /// Reads an access's direction and width out of its opcode tag.
    ///
    /// Both come from the tag rather than from separate parameters, because the
    /// format already carries them together -- an eight-bit signed load and an
    /// eight-bit unsigned one are the same width and not the same instruction.
    /// Returning the direction lets the caller catch a store tag arriving on
    /// the load directive, which would otherwise emit a read where a write
    /// was meant.
    #[inline]
    fn width_of(&self, operation: u32) -> Result<(bool, Width)> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some((load, width)) = tag.and_then(access) else {
            bail!(Unsupported, "this machine spells no such access")
        };
        Ok((load, width))
    }

    /// Ends a body: spill, set the status, unwind any frame, return.
    ///
    /// The order is forced. Spilling after the epilogue would write through a
    /// frame pointer that no longer stands, and setting the status before
    /// the spill would let a spill store clobber the status register.
    fn leave(&mut self, status: u32) -> Result<()> {
        self.cache.spill(&mut self.assembler)?;
        self.assembler.status(status)?;
        if self.standing {
            self.assembler.epilogue()?;
        }
        self.assembler.ret()?;
        Ok(())
    }
}

impl<const REGISTERS: usize> Environment
    for NativeMachine<'_, REGISTERS>
{
    /// Answers what the caller declared when the machine was built.
    ///
    /// Not derived from the host, because this machine emits for a host that
    /// may not be the one it is running on; the declaration is the caller's
    /// statement about the target and this code has no better source.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// The memory the caller lent. Present because the trait names one state
    /// and one emission half; an emitting machine still holds the guest's
    /// memory so that a caller can prepare it before running the code.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    /// The guest register file the emitted code loads from and spills to. It is
    /// real state, not a placeholder: the cache above holds values in host
    /// registers only within a step run, and the file is where they live
    /// between.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Refuses to run, but only after checking the record was emitted.
    ///
    /// The lookup happens first so that the two failures are distinguishable: a
    /// record that was never emitted is `NotFound`, while one that was is
    /// `Unsupported`. This machine writes machine code and hands it back;
    /// jumping into it needs a mapping this machine does not own.
    fn enter(&mut self, record: u32) -> Result<u32> {
        if self.record(record).is_none() {
            bail!(NotFound, "nothing was emitted for that record")
        }
        bail!(
            Unsupported,
            "this machine emits a body; running one is the caller's to do \
             with the code it was given"
        )
    }

    /// Refuses. The emitted code reaches the host through the dispatch slot the
    /// options name, so a host call is a store and an indirect call in the body
    /// -- not something this machine performs on the guest's behalf.
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        bail!(
            Unsupported,
            "a host call is reached through the file, not through this"
        )
    }
}

impl<const REGISTERS: usize> Machine
    for NativeMachine<'_, REGISTERS>
{
    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    /// Begins a body, recording where its code and map start.
    ///
    /// The cache is rebuilt rather than merely spilled: nothing may be held
    /// across a record boundary, and a fresh cache makes that structural
    /// instead of depending on the previous body having ended cleanly.
    /// `held` is carried over because it is the machine's width, not the
    /// body's.
    ///
    /// Refusing a nested open keeps the start marks single-valued; without it a
    /// close would report a length spanning two bodies.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "native_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one was already open")
        }
        self.open =
            Some((record, self.assembler.here(), self.assembler.entries()));
        self.cache = Cache::new(self.cache.held);
        self.frame = false;
        self.standing = false;
        self.steps = 0;
        Ok(())
    }

    /// Closes the record and writes every distance inside it.
    ///
    /// A transfer names a directed step, and the map says which instruction
    /// each step begins at, so nothing outside this record is needed to
    /// resolve one.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "native_close",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn close(&mut self) -> Result<usize> {
        let Some((record, code, map)) = self.open.take() else {
            bail!(InvalidInput, "a record closed with none open")
        };
        for index in map..self.assembler.entries() {
            let Some(entry) = usize::try_from(index)
                .ok()
                .and_then(|index| self.assembler.map().get(index).copied())
            else {
                bail!(NotFound, "a record ends past what was written")
            };
            if !matches!(entry.kind, Kind::Branch | Kind::Jump) {
                continue;
            }
            let wanted = entry.distance as u32;
            let Some(offset) = self.assembler.step_at(map, wanted) else {
                bail!(InvalidData, "a transfer names a step nothing emitted")
            };
            let after = i64::from(entry.offset) + i64::from(entry.length);
            let Ok(distance) = i32::try_from(i64::from(offset) - after) else {
                bail!(InvalidData, "a body reaches further than a branch can")
            };
            self.assembler.resolve(index, distance)?;
        }
        let code_len = self.assembler.here() - code;
        let map_len = self.assembler.entries() - map;
        let slot = self.placed.get_mut(self.placed_len).ok_or_else(|| {
            error!(StorageFull, "the record table holds no further body")
        })?;
        *slot = Placed {
            record,
            code,
            code_len,
            map,
            map_len,
            steps: self.steps,
            frame: self.frame,
        };
        self.placed_len += 1;
        Ok(code_len as usize)
    }

    /// Materialises a constant into whatever host register the guest one is
    /// held in.
    ///
    /// Nothing is pinned, because the constant has no operand to protect -- the
    /// destination is the only register involved.
    #[inline]
    fn emit_const(&mut self, register: u8, value: u64) -> Result<()> {
        self.step();
        let host = self.cache.write(register, 0, &mut self.assembler)?;
        self.assembler.constant(host, value as i64, register)?;
        Ok(())
    }

    /// Copies one guest register to another, and emits nothing when both are
    /// already held in the same host register.
    ///
    /// The source's pin is passed into the destination's allocation, so the
    /// copy cannot evict the very value it is about to read.
    fn emit_move(&mut self, into: u8, from: u8) -> Result<()> {
        self.step();
        let (source, pinned) = self.cache.read(from, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        if destination != source {
            self.assembler.copy(destination, source, into)?;
        }
        Ok(())
    }

    /// Emits an arithmetic, logical, or comparison step.
    ///
    /// Both operands are read before the destination is allocated, and each
    /// read pins what the previous one took, so a three-register step
    /// cannot lose an operand to its own destination. That accumulation of
    /// pins is what `FLOOR` is sized for.
    ///
    /// Comparison opcodes take a different shape from arithmetic ones -- a
    /// compare and a conditional set rather than one instruction -- so the
    /// opcode is classified here rather than passed through to the
    /// assembler.
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.step();
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        let (first, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let (second, held) =
            self.cache.read(right, pinned, &mut self.assembler)?;
        let compare = match opcode {
            Opcode::Xult64 | Opcode::Xult32 => Some(Condition::Below),
            Opcode::Xulteq64 | Opcode::Xulteq32 => {
                Some(Condition::BelowOrEqual)
            }
            Opcode::Xslt64 | Opcode::Xslt32 => Some(Condition::Less),
            Opcode::Xslteq64 | Opcode::Xslteq32 => Some(Condition::LessOrEqual),
            Opcode::Xeq64 | Opcode::Xeq32 => Some(Condition::Zero),
            Opcode::Xneq64 | Opcode::Xneq32 => Some(Condition::NotZero),
            _ => None,
        };
        if let Some(condition) = compare {
            self.assembler.compare(first, second)?;
            let destination =
                self.cache.write(into, pinned | held, &mut self.assembler)?;
            self.assembler.set(destination, condition, into)?;
            return Ok(());
        }
        let destination =
            self.cache.write(into, pinned | held, &mut self.assembler)?;
        if destination != first {
            self.assembler.copy(destination, first, into)?;
        }
        match opcode {
            Opcode::Xadd64 | Opcode::Xadd32 => {
                self.assembler.add(destination, second, into)?;
            }
            Opcode::Xsub64 | Opcode::Xsub32 => {
                self.assembler.subtract(destination, second, into)?;
            }
            Opcode::XBand64 | Opcode::XBand32 => {
                self.assembler.bitwise(0x21, destination, second, into)?;
            }
            Opcode::XBor64 | Opcode::XBor32 => {
                self.assembler.bitwise(0x09, destination, second, into)?;
            }
            Opcode::XBxor64 | Opcode::XBxor32 => {
                self.assembler.bitwise(0x31, destination, second, into)?;
            }
            _ => bail!(Unsupported, "this machine spells no such step"),
        }
        Ok(())
    }

    /// Folds the immediate, because this machine spells one in the step.
    ///
    /// Every one of these forms is one instruction here with the constant in
    /// its own field, which is why this machine's capabilities answer that it
    /// folds. A constant wider than that field still folds: it goes into the
    /// scratch register first, which is reserved and holds nothing a guest
    /// named, so it costs an instruction rather than a refusal.
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some(opcode) = tag else {
            bail!(Unsupported, "no instruction is spelled {operation}")
        };
        let extension = match opcode {
            Opcode::Xadd32U8
            | Opcode::Xadd32U32
            | Opcode::Xadd64U8
            | Opcode::Xadd64U32 => 0,
            Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xsub64U8
            | Opcode::Xsub64U32 => 5,
            Opcode::Xband32S8
            | Opcode::Xband32S32
            | Opcode::Xband64S8
            | Opcode::Xband64S32 => 4,
            Opcode::Xbor32S8
            | Opcode::Xbor32S32
            | Opcode::Xbor64S8
            | Opcode::Xbor64S32 => 1,
            Opcode::Xbxor32S8
            | Opcode::Xbxor32S32
            | Opcode::Xbxor64S8
            | Opcode::Xbxor64S32 => 6,
            _ => bail!(Unsupported, "this machine spells no such step"),
        };
        self.step();
        let (source, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        if destination != source {
            self.assembler.copy(destination, source, into)?;
        }
        match i32::try_from(immediate) {
            Ok(value) => {
                self.assembler.combine_constant(
                    extension,
                    destination,
                    value,
                    into,
                )?;
            }
            Err(_) => {
                self.assembler.constant(SCRATCH, immediate, into)?;
                let opcode = match extension {
                    0 => 0x01,
                    1 => 0x09,
                    4 => 0x21,
                    5 => 0x29,
                    _ => 0x31,
                };
                self.assembler.bitwise(opcode, destination, SCRATCH, into)?;
            }
        }
        Ok(())
    }

    /// Emits a load, refusing a store tag that arrived on this directive.
    ///
    /// The direction check is not redundant with the backend: the tag is a
    /// `u32` from the format and nothing in the type system stops a store
    /// tag reaching here. Emitting the wrong direction would produce a body
    /// that reads where it should write, which no later check would catch.
    ///
    /// A displacement wider than `i32` is refused rather than materialised into
    /// a register, because materialising would need a scratch register this
    /// step has not reserved.
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.step();
        let (load, width) = self.width_of(operation)?;
        if !load {
            bail!(InvalidInput, "a store arrived where a load was directed")
        }
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(InvalidData, "an access reaches further than one offset")
        };
        let (address, pinned) =
            self.cache.read(base, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        self.assembler.memory_load(
            destination,
            address,
            displacement,
            width,
            into,
        )?;
        Ok(())
    }

    /// Emits a store, refusing a load tag for the same reason the load refuses
    /// a store tag.
    ///
    /// The value is read after the address so that the address's pin protects
    /// it, and no destination is allocated at all -- a store writes memory,
    /// not a register.
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.step();
        let (load, width) = self.width_of(operation)?;
        if load {
            bail!(InvalidInput, "a load arrived where a store was directed")
        }
        let Ok(displacement) = i32::try_from(offset) else {
            bail!(InvalidData, "an access reaches further than one offset")
        };
        let (address, pinned) =
            self.cache.read(base, 0, &mut self.assembler)?;
        let (value, _) = self.cache.read(from, pinned, &mut self.assembler)?;
        self.assembler.memory_store(
            value,
            address,
            displacement,
            width,
            from,
        )?;
        Ok(())
    }

    /// Spills before the jump, then aims it at a directed step ordinal.
    ///
    /// The spill is what makes the jump legal: the code at the target has its
    /// own idea of which host registers hold what, and the only state both
    /// sides agree on is the register file itself.
    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        let entry = self.assembler.jump()?;
        self.assembler.aim(entry, target)
    }

    /// Emits a comparison and a conditional transfer.
    ///
    /// The operands are read before the spill, not after: the spill empties the
    /// cache, so reading afterwards would reload from the file the values that
    /// were just written to it. The compare itself is emitted after the
    /// spill because the flags it sets must survive to the branch, and a
    /// spill store would not disturb them.
    ///
    /// Three shapes are covered -- register against register, register against
    /// a constant, and register against zero -- because the tag says which,
    /// and forcing a constant into a register would cost an allocation the
    /// branch has no room for.
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        self.step();
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let Some((condition, pair, constant)) = tag.and_then(comparison) else {
            bail!(Unsupported, "this machine spells no such branch")
        };
        let (first, pinned) = self.cache.read(left, 0, &mut self.assembler)?;
        let second = if pair {
            Some(self.cache.read(right, pinned, &mut self.assembler)?.0)
        } else {
            None
        };
        self.cache.spill(&mut self.assembler)?;
        match (second, constant) {
            (Some(second), _) => {
                self.assembler.compare(first, second)?;
            }
            (None, true) => {
                let Ok(value) = i32::try_from(immediate) else {
                    bail!(InvalidData, "a branch compares a wider constant")
                };
                self.assembler.compare_constant(first, value)?;
            }
            (None, false) => {
                self.assembler.test(first)?;
            }
        }
        let entry = self.assembler.branch(condition)?;
        self.assembler.aim(entry, target)
    }

    /// Writes every held register back, because control may arrive here.
    ///
    /// This is the directive that lets this machine hold a guest register in
    /// a host one at all: without it every step would have to write back, and
    /// with it a run holds until something can reach into the middle of it.
    #[inline]
    fn emit_label(&mut self, _step: u32) -> Result<()> {
        self.cache.spill(&mut self.assembler)
    }

    /// Reads the frame pointer into a guest register. Nothing is pinned,
    /// because the frame pointer is not held in the cache -- it is a fixed
    /// host register outside [`HELD`].
    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.step();
        let destination = self.cache.write(into, 0, &mut self.assembler)?;
        self.assembler.read_frame(destination, into)?;
        Ok(())
    }

    /// Emits a call whose distance is not yet known, and records it for
    /// linking.
    ///
    /// The spill is before the call because the callee sees the register file
    /// and not this body's cache. The distance is left pending because the
    /// callee may not have been emitted yet, which is why records can be
    /// emitted in any order.
    fn emit_call(&mut self, record: u32) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        let entry = self.assembler.call()?;
        let slot = self.pending.get_mut(self.pending_len).ok_or_else(|| {
            error!(StorageFull, "the pending table holds no further entry")
        })?;
        *slot = Pending { entry, record };
        self.pending_len += 1;
        Ok(())
    }

    /// Reads the target register before spilling, then calls through it.
    ///
    /// The order matters: after the spill the cache is empty, so reading first
    /// is what keeps the target in a host register across the spill instead
    /// of being reloaded from a file the call is about to hand to the
    /// callee.
    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        self.step();
        let (host, _) = self.cache.read(register, 0, &mut self.assembler)?;
        self.cache.spill(&mut self.assembler)?;
        self.assembler.call_through(host, register)?;
        Ok(())
    }

    /// Spills, loads the host dispatch pointer from its slot, and calls through
    /// it.
    ///
    /// The pointer is loaded per call rather than kept in a register, because a
    /// register holding it across a body would be one fewer for the cache and
    /// the host call is not the hot path. The slot itself is an option so
    /// that a caller decides where the dispatch pointer lives.
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        self.assembler
            .scratch_load(self.options.host_dispatch_slot)?;
        let Ok(names) = u8::try_from(ordinal) else {
            bail!(InvalidInput, "no host call is spelled {ordinal}")
        };
        self.assembler.call_through(SCRATCH, names)?;
        Ok(())
    }

    /// Stands the frame up on first use, then reserves the bytes.
    ///
    /// The prologue is emitted lazily rather than at `open`, so a body that
    /// never opens a frame pays no prologue at all -- which is most bodies.
    /// `frame` is recorded separately from `standing` because the placed
    /// record has to say whether the body ever stood, even after the
    /// epilogue took it back down.
    fn emit_frame_open(&mut self, bytes: u32) -> Result<()> {
        self.step();
        if !self.standing {
            self.assembler.prologue()?;
            self.standing = true;
            self.frame = true;
        }
        if bytes != 0 {
            self.assembler.reserve(bytes)?;
        }
        Ok(())
    }

    /// Releases the bytes and takes the frame back down.
    ///
    /// The release is before the epilogue because it is expressed relative to
    /// the standing frame; afterwards there is no frame pointer to be
    /// relative to.
    fn emit_frame_close(&mut self, bytes: u32) -> Result<()> {
        self.step();
        if bytes != 0 {
            self.assembler.release(bytes)?;
        }
        if self.standing {
            self.assembler.epilogue()?;
            self.standing = false;
        }
        Ok(())
    }

    /// Emits the two unary shapes this machine spells.
    ///
    /// A move whose source and destination land in the same host register emits
    /// nothing, which is the common case after the cache has already placed
    /// both. Any other tag is refused rather than approximated: a
    /// truncation emitted as a copy would be wrong in exactly the bits that
    /// matter.
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        self.step();
        let tag = u16::try_from(operation).ok().and_then(Opcode::from_tag);
        let (source, pinned) = self.cache.read(from, 0, &mut self.assembler)?;
        let destination =
            self.cache.write(into, pinned, &mut self.assembler)?;
        match tag {
            Some(Opcode::Zext32) => {
                self.assembler.extend(destination, source, into)?;
            }
            Some(Opcode::Xmov) => {
                if destination != source {
                    self.assembler.copy(destination, source, into)?;
                }
            }
            _ => bail!(Unsupported, "this machine spells no such step"),
        }
        Ok(())
    }

    /// Refuses.
    ///
    /// There is no bulk step in the instruction set this emits and no host
    /// routine reachable from a body that has already spilled its cache.
    /// Refusing tells the backend to lower the copy itself; expanding it
    /// here would be a loop this machine has no register budget to hold.
    #[inline]
    fn emit_memory(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this machine has no bulk memory step and no host routine to \
             reach for one"
        )
    }

    /// Declines every constant copy, because there is nothing to expand into.
    ///
    /// A machine that expanded one would emit the loop itself; this one has
    /// no ceiling to expand under until it does, and saying so is what stops
    /// a backend from believing the copy was taken.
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

    /// Refuses, because this emitter writes only the general-register subset.
    /// Saying so lets a backend choose a scalar lowering rather than
    /// discovering the gap when the code runs.
    #[inline]
    fn emit_vector(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        bail!(Unsupported, "this machine spells no vector step")
    }

    /// Refuses, for the same reason as the vector lane: no lane exists, and a
    /// plain access emitted in an atomic's place would be silently wrong
    /// under concurrency rather than loudly wrong here.
    #[inline]
    fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _operand: u8,
    ) -> Result<()> {
        bail!(Unsupported, "this machine spells no atomic step")
    }

    /// Ends the body with the trapped status.
    ///
    /// The spill happens even though the body is about to stop, so that the
    /// register file a caller inspects afterwards reflects what the guest had
    /// reached. The kind and the program counter are dropped: this status word
    /// is all the emitted code has room to answer with.
    fn emit_trap(&mut self, _kind: u32, _pc: u32) -> Result<()> {
        self.step();
        self.cache.spill(&mut self.assembler)?;
        self.assembler.status(self.options.status_trapped)?;
        if self.standing {
            self.assembler.epilogue()?;
        }
        self.assembler.trap()?;
        Ok(())
    }

    /// Ends the body with the returned status, through the same
    /// `leave` sequence the trap uses, so a returning and a trapping body
    /// unwind identically and differ only in the status word.
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.step();
        self.leave(self.options.status_returned)
    }
}
