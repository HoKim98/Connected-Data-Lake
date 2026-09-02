//! The host instructions a compiling machine writes, and the map of them.
//!
//! Handed over from `contrib/polytime-backend-jit`, where it was written as
//! that backend's `src/encode.rs` before emission was ruled to be the
//! machine's work rather than a backend's. What changed in the move is that
//! it writes into slices the caller lends instead of onto a heap, so it
//! matches the rest of this crate: a machine may be hardware, and hardware
//! has no heap.
//!
//! Every emitter records one entry naming what it wrote, where, how long it
//! was and which directed step it belongs to. The map is what makes an
//! assertion about emitted code an assertion rather than a search for a byte
//! that might be an operand of something else: a caller reads the instruction
//! this crate says it wrote, at the offset it says it wrote it at.

use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

pub use crate::consts::{FILE, FRAME, HELD, MEMORY, SCRATCH, STACK};

/// What one emitted host instruction is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// The frame a body was entered with was pushed.
    Prologue = 0,
    /// The frame a body was entered with was popped.
    Epilogue = 1,
    /// One guest register was fetched out of the file.
    FileLoad = 2,
    /// One guest register was written back to the file.
    FileStore = 3,
    /// The guest linear memory was read.
    MemoryLoad = 4,
    /// The guest linear memory was written.
    MemoryStore = 5,
    /// A constant was placed in a register.
    Constant = 6,
    /// A register was copied.
    Move = 7,
    /// Two registers were combined.
    Arithmetic = 8,
    /// Two registers were compared.
    Compare = 9,
    /// A condition decided where the next fetch is.
    Branch = 10,
    /// The next fetch was named unconditionally.
    Jump = 11,
    /// Another body was entered at an address written into the instruction.
    DirectCall = 12,
    /// Another body was entered through a register.
    IndirectCall = 13,
    /// The body answered its caller.
    Return = 14,
    /// The body refused to go on.
    Trap = 15,
}

impl Kind {
    /// Answers the kind one written number names.
    pub const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Prologue,
            1 => Self::Epilogue,
            2 => Self::FileLoad,
            3 => Self::FileStore,
            4 => Self::MemoryLoad,
            5 => Self::MemoryStore,
            6 => Self::Constant,
            7 => Self::Move,
            8 => Self::Arithmetic,
            9 => Self::Compare,
            10 => Self::Branch,
            11 => Self::Jump,
            12 => Self::DirectCall,
            13 => Self::IndirectCall,
            14 => Self::Return,
            15 => Self::Trap,
            _ => return None,
        })
    }
}

/// One emitted host instruction, as the map names it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Where in the code this instruction begins.
    pub offset: u32,
    /// The directed step this instruction was emitted for.
    ///
    /// One step may take several instructions, so this is what lets a
    /// transfer naming a step ordinal find the byte that step begins at.
    pub step: u32,
    /// The distance a transfer carries, once it has been resolved.
    pub distance: i32,
    /// How many bytes the instruction occupies.
    pub length: u16,
    /// What the instruction is.
    pub kind: Kind,
    /// The guest register or host ordinal the instruction names.
    pub names: u8,
}

impl Entry {
    /// The entry a map slot holds before anything was written into it.
    pub const EMPTY: Self = Self {
        offset: 0,
        step: 0,
        distance: 0,
        length: 0,
        kind: Kind::Return,
        names: 0,
    };
}

/// The condition one branch is taken on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    /// Taken when the compared operands were equal, or the tested one zero.
    Zero,
    /// Taken when they were not.
    NotZero,
    /// Taken when the left was below the right, unsigned.
    Below,
    /// Taken when the left was below or equal to the right, unsigned.
    BelowOrEqual,
    /// Taken when the left was less than the right, signed.
    Less,
    /// Taken when the left was less than or equal to the right, signed.
    LessOrEqual,
}

impl Condition {
    /// The second opcode byte of the near-form conditional jump for this
    /// condition.
    ///
    /// These are the architecture's own encodings, not a numbering chosen here,
    /// so the table is a transcription and the only way to check it is
    /// against the instruction-set reference. `const` so the branch emitter
    /// costs one constant rather than a call.
    const fn tail(self) -> u8 {
        match self {
            Self::Zero => 0x84,
            Self::NotZero => 0x85,
            Self::Below => 0x82,
            Self::BelowOrEqual => 0x86,
            Self::Less => 0x8c,
            Self::LessOrEqual => 0x8e,
        }
    }
}

/// How wide one access to the guest linear memory is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Width {
    /// How many bytes the access touches.
    pub bytes: u8,
    /// Whether a load fills the register with the sign it read.
    pub signed: bool,
}

/// Host instructions written into a caller's slice, and the map of them.
#[derive(Debug)]
pub struct Assembler<'a> {
    code: &'a mut [u8],
    map: &'a mut [Entry],
    written: usize,
    entries: usize,
    step: u32,
}

impl<'a> Assembler<'a> {
    /// Lends this assembler the room it writes into.
    pub fn new(code: &'a mut [u8], map: &'a mut [Entry]) -> Self {
        Self {
            code,
            map,
            written: 0,
            entries: 0,
            step: 0,
        }
    }

    /// Answers the code written so far.
    #[inline]
    pub fn code(&self) -> &[u8] {
        self.code.get(..self.written).unwrap_or_default()
    }

    /// Answers the map of what was written so far.
    #[inline]
    pub fn map(&self) -> &[Entry] {
        self.map.get(..self.entries).unwrap_or_default()
    }

    /// Answers where the next instruction will begin.
    #[inline]
    pub const fn here(&self) -> u32 {
        self.written as u32
    }

    /// Answers how many instructions have been written down.
    #[inline]
    pub const fn entries(&self) -> u32 {
        self.entries as u32
    }

    /// Names which directed step the instructions that follow belong to.
    #[inline]
    pub const fn stepping(&mut self, step: u32) {
        self.step = step;
    }

    /// Answers where one directed step's first instruction begins.
    #[inline]
    pub fn step_at(&self, first: u32, step: u32) -> Option<u32> {
        self.map
            .get(usize::try_from(first).ok()?..self.entries)?
            .iter()
            .find(|entry| entry.step == step)
            .map(|entry| entry.offset)
    }

    /// Records which directed step one transfer means to reach.
    ///
    /// The distance is not known until every step of the record has an
    /// address, so the ordinal sits in the entry until the record closes and
    /// the distance replaces it.
    pub fn aim(&mut self, entry: u32, target: u32) -> Result<()> {
        let slot = self
            .map
            .get_mut(entry as usize)
            .ok_or_else(|| error!(InvalidInput, "no such instruction"))?;
        slot.distance = target as i32;
        Ok(())
    }

    /// Writes one distance into an already-written transfer.
    pub fn resolve(&mut self, entry: u32, distance: i32) -> Result<()> {
        let slot = self
            .map
            .get_mut(entry as usize)
            .ok_or_else(|| error!(InvalidInput, "no such instruction"))?;
        slot.distance = distance;
        let at = slot.offset as usize + slot.length as usize - 4;
        let cell = self
            .code
            .get_mut(at..at + 4)
            .ok_or_else(|| error!(InvalidData, "a transfer with no room"))?;
        cell.copy_from_slice(&distance.to_le_bytes());
        Ok(())
    }

    /// Appends raw bytes to the code buffer, or fails when it is full.
    ///
    /// Every instruction in this file goes through here, so there is one bounds
    /// check for the whole encoder rather than one per emitter. The buffer is
    /// lent and never grown, which is what lets this crate run with no
    /// allocator.
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self.written + bytes.len();
        let cell = self.code.get_mut(self.written..end).ok_or_else(|| {
            error!(StorageFull, "the code buffer holds no further instruction")
        })?;
        cell.copy_from_slice(bytes);
        self.written = end;
        Ok(())
    }

    /// Records one finished instruction in the map and answers its entry index.
    ///
    /// The length is measured from `at` rather than counted as bytes are
    /// written, because an instruction here is several `put` calls whose
    /// sizes depend on which prefixes were needed. The step ordinal comes
    /// from the assembler's current step, so the map says which directive
    /// produced this instruction -- which is what a jump to a directed step
    /// ordinal is later resolved through.
    ///
    /// The returned index is how a caller later comes back to patch a distance
    /// that was not known when the instruction was written.
    fn close(&mut self, at: u32, kind: Kind, names: u8) -> Result<u32> {
        let index = self.entries;
        let slot = self.map.get_mut(index).ok_or_else(|| {
            error!(StorageFull, "the map holds no further instruction")
        })?;
        *slot = Entry {
            offset: at,
            step: self.step,
            distance: 0,
            length: (self.written as u32 - at) as u16,
            kind,
            names,
        };
        self.entries += 1;
        Ok(index as u32)
    }

    /// Writes the REX prefix, and writes nothing when it would carry no bits.
    ///
    /// A bare `0x40` is a legal but redundant prefix; skipping it shortens
    /// every instruction on the low eight registers, which is most of them.
    /// The three register operands contribute only their fourth bit, since
    /// the low three sit in ModRM and SIB.
    fn rex(&mut self, wide: bool, reg: u8, index: u8, rm: u8) -> Result<()> {
        let byte = 0x40
            | (u8::from(wide) << 3)
            | ((reg >> 3) << 2)
            | ((index >> 3) << 1)
            | (rm >> 3);
        if byte == 0x40 {
            return Ok(());
        }
        self.put(&[byte])
    }

    /// Writes the ModRM byte, masking each register to its low three bits.
    ///
    /// The masking is not defensive: the fourth bit belongs in the REX prefix,
    /// and letting it through here would land it in the neighbouring field.
    #[inline]
    fn modrm(&mut self, mode: u8, reg: u8, rm: u8) -> Result<()> {
        self.put(&[(mode << 6) | ((reg & 7) << 3) | (rm & 7)])
    }

    /// Writes the SIB byte, masking for the same reason ModRM does.
    #[inline]
    fn sib(&mut self, scale: u8, index: u8, base: u8) -> Result<()> {
        self.put(&[(scale << 6) | ((index & 7) << 3) | (base & 7)])
    }

    /// Writes a four-byte immediate little-endian, which is the only order the
    /// instruction encoding admits regardless of the host.
    #[inline]
    fn immediate32(&mut self, value: i32) -> Result<()> {
        self.put(&value.to_le_bytes())
    }

    /// Writes a base-plus-displacement operand, always in the four-byte
    /// displacement form.
    ///
    /// Mode `0b10` is used even for a displacement that would fit in one byte,
    /// and even for zero. The cost is three bytes; what it buys is that
    /// every access encodes to a fixed length, so an instruction's size
    /// does not change when a displacement does -- which is what keeps the
    /// map's lengths stable while a body is still being built.
    #[inline]
    fn based(&mut self, reg: u8, base: u8, displacement: i32) -> Result<()> {
        self.modrm(0b10, reg, base)?;
        self.immediate32(displacement)
    }

    /// Writes a base-plus-index-plus-displacement operand.
    ///
    /// `rm` is forced to `0b100`, which is the encoding's escape meaning "a SIB
    /// byte follows" rather than a register name. Scale is fixed at zero
    /// because PolyASM's addressing has no scaled index to express.
    #[inline]
    fn indexed(
        &mut self,
        reg: u8,
        base: u8,
        index: u8,
        displacement: i32,
    ) -> Result<()> {
        self.modrm(0b10, reg, 0b100)?;
        self.sib(0, index, base)?;
        self.immediate32(displacement)
    }

    /// Pushes the frame a body was entered with.
    pub fn prologue(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0x50 | (FRAME & 7)])?;
        self.rex(true, STACK, 0, FRAME)?;
        self.put(&[0x89])?;
        self.modrm(0b11, STACK, FRAME)?;
        self.close(at, Kind::Prologue, 0)
    }

    /// Pops the frame a body stands in.
    pub fn epilogue(&mut self) -> Result<u32> {
        let at = self.here();
        self.rex(true, FRAME, 0, STACK)?;
        self.put(&[0x89])?;
        self.modrm(0b11, FRAME, STACK)?;
        self.put(&[0x58 | (FRAME & 7)])?;
        self.close(at, Kind::Epilogue, 0)
    }

    /// Reserves slack on the stack the body stands on.
    pub fn reserve(&mut self, bytes: u32) -> Result<u32> {
        let at = self.here();
        self.rex(true, 0, 0, STACK)?;
        self.put(&[0x81])?;
        self.modrm(0b11, 5, STACK)?;
        self.immediate32(bytes as i32)?;
        self.close(at, Kind::Prologue, 0)
    }

    /// Releases slack the body reserved.
    pub fn release(&mut self, bytes: u32) -> Result<u32> {
        let at = self.here();
        self.rex(true, 0, 0, STACK)?;
        self.put(&[0x81])?;
        self.modrm(0b11, 0, STACK)?;
        self.immediate32(bytes as i32)?;
        self.close(at, Kind::Epilogue, 0)
    }

    /// Fetches one guest register out of the file.
    #[inline]
    pub fn file_load(&mut self, host: u8, guest: u8) -> Result<u32> {
        let at = self.here();
        self.rex(true, host, 0, FILE)?;
        self.put(&[0x8b])?;
        self.based(host, FILE, i32::from(guest) * 8)?;
        self.close(at, Kind::FileLoad, guest)
    }

    /// Writes one guest register back into the file.
    #[inline]
    pub fn file_store(&mut self, host: u8, guest: u8) -> Result<u32> {
        let at = self.here();
        self.rex(true, host, 0, FILE)?;
        self.put(&[0x89])?;
        self.based(host, FILE, i32::from(guest) * 8)?;
        self.close(at, Kind::FileStore, guest)
    }

    /// Fetches one slot of the file into the scratch register.
    #[inline]
    pub fn scratch_load(&mut self, slot: u32) -> Result<u32> {
        let at = self.here();
        self.rex(true, SCRATCH, 0, FILE)?;
        self.put(&[0x8b])?;
        self.based(SCRATCH, FILE, slot as i32 * 8)?;
        self.close(at, Kind::FileLoad, slot as u8)
    }

    /// Reads the guest linear memory at one register plus one offset.
    pub fn memory_load(
        &mut self,
        host: u8,
        base: u8,
        displacement: i32,
        width: Width,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        match (width.bytes, width.signed) {
            (8, _) => {
                self.rex(true, host, base, MEMORY)?;
                self.put(&[0x8b])?;
            }
            (4, false) => {
                self.rex(false, host, base, MEMORY)?;
                self.put(&[0x8b])?;
            }
            (4, true) => {
                self.rex(true, host, base, MEMORY)?;
                self.put(&[0x63])?;
            }
            (2, signed) => {
                self.rex(true, host, base, MEMORY)?;
                self.put(&[0x0f, if signed { 0xbf } else { 0xb7 }])?;
            }
            (_, signed) => {
                self.rex(true, host, base, MEMORY)?;
                self.put(&[0x0f, if signed { 0xbe } else { 0xb6 }])?;
            }
        }
        self.indexed(host, MEMORY, base, displacement)?;
        self.close(at, Kind::MemoryLoad, guest)
    }

    /// Writes the guest linear memory at one register plus one offset.
    pub fn memory_store(
        &mut self,
        host: u8,
        base: u8,
        displacement: i32,
        width: Width,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        match width.bytes {
            8 => {
                self.rex(true, host, base, MEMORY)?;
                self.put(&[0x89])?;
            }
            4 => {
                self.rex(false, host, base, MEMORY)?;
                self.put(&[0x89])?;
            }
            2 => {
                self.put(&[0x66])?;
                self.rex(false, host, base, MEMORY)?;
                self.put(&[0x89])?;
            }
            _ => {
                self.rex(false, host, base, MEMORY)?;
                self.put(&[0x88])?;
            }
        }
        self.indexed(host, MEMORY, base, displacement)?;
        self.close(at, Kind::MemoryStore, guest)
    }

    /// Places one constant in a register.
    pub fn constant(&mut self, host: u8, value: i64, guest: u8) -> Result<u32> {
        let at = self.here();
        if let Ok(narrow) = i32::try_from(value) {
            self.rex(true, 0, 0, host)?;
            self.put(&[0xc7])?;
            self.modrm(0b11, 0, host)?;
            self.immediate32(narrow)?;
        } else {
            self.rex(true, 0, 0, host)?;
            self.put(&[0xb8 | (host & 7)])?;
            self.put(&value.to_le_bytes())?;
        }
        self.close(at, Kind::Constant, guest)
    }

    /// Places one status in the register a body answers through.
    #[inline]
    pub fn status(&mut self, value: u32) -> Result<u32> {
        let at = self.here();
        self.put(&[0xb8 | (SCRATCH & 7)])?;
        self.put(&value.to_le_bytes())?;
        self.close(at, Kind::Constant, 0)
    }

    /// Copies one register into another.
    #[inline]
    pub fn copy(
        &mut self,
        destination: u8,
        source: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, source, 0, destination)?;
        self.put(&[0x89])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Move, guest)
    }

    /// Copies the frame pointer into one register.
    #[inline]
    pub fn read_frame(&mut self, destination: u8, guest: u8) -> Result<u32> {
        self.copy(destination, FRAME, guest)
    }

    /// Copies the low half of one register into another, zero-extending.
    #[inline]
    pub fn extend(
        &mut self,
        destination: u8,
        source: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(false, source, 0, destination)?;
        self.put(&[0x89])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Move, guest)
    }

    /// Adds one register into another.
    #[inline]
    pub fn add(
        &mut self,
        destination: u8,
        source: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, source, 0, destination)?;
        self.put(&[0x01])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Arithmetic, guest)
    }

    /// Subtracts one register from another.
    #[inline]
    pub fn subtract(
        &mut self,
        destination: u8,
        source: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, source, 0, destination)?;
        self.put(&[0x29])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Arithmetic, guest)
    }

    /// Combines one register into another bitwise.
    #[inline]
    pub fn bitwise(
        &mut self,
        opcode: u8,
        destination: u8,
        source: u8,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, source, 0, destination)?;
        self.put(&[opcode])?;
        self.modrm(0b11, source, destination)?;
        self.close(at, Kind::Arithmetic, guest)
    }

    /// Combines one constant into a register, by its opcode extension.
    ///
    /// The extension is the `/digit` of the group-one encoding: zero adds,
    /// one ors, four ands, five subtracts, six exclusive-ors.
    pub fn combine_constant(
        &mut self,
        extension: u8,
        host: u8,
        value: i32,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, 0, 0, host)?;
        self.put(&[0x81])?;
        self.modrm(0b11, extension, host)?;
        self.immediate32(value)?;
        self.close(at, Kind::Arithmetic, guest)
    }

    /// Adds one constant into a register.
    pub fn add_constant(
        &mut self,
        host: u8,
        value: i32,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(true, 0, 0, host)?;
        self.put(&[0x81])?;
        self.modrm(0b11, 0, host)?;
        self.immediate32(value)?;
        self.close(at, Kind::Arithmetic, guest)
    }

    /// Compares two registers.
    #[inline]
    pub fn compare(&mut self, left: u8, right: u8) -> Result<u32> {
        let at = self.here();
        self.rex(true, right, 0, left)?;
        self.put(&[0x39])?;
        self.modrm(0b11, right, left)?;
        self.close(at, Kind::Compare, 0)
    }

    /// Compares one register against one constant.
    pub fn compare_constant(&mut self, left: u8, value: i32) -> Result<u32> {
        let at = self.here();
        self.rex(true, 0, 0, left)?;
        self.put(&[0x81])?;
        self.modrm(0b11, 7, left)?;
        self.immediate32(value)?;
        self.close(at, Kind::Compare, 0)
    }

    /// Compares one register against itself.
    #[inline]
    pub fn test(&mut self, host: u8) -> Result<u32> {
        let at = self.here();
        self.rex(true, host, 0, host)?;
        self.put(&[0x85])?;
        self.modrm(0b11, host, host)?;
        self.close(at, Kind::Compare, 0)
    }

    /// Places one condition's answer in a register, as zero or one.
    pub fn set(
        &mut self,
        host: u8,
        condition: Condition,
        guest: u8,
    ) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, host)?;
        self.put(&[0x0f, condition.tail() + 0x10])?;
        self.modrm(0b11, 0, host)?;
        self.rex(true, host, 0, host)?;
        self.put(&[0x0f, 0xb6])?;
        self.modrm(0b11, host, host)?;
        self.close(at, Kind::Arithmetic, guest)
    }

    /// Writes a branch with an unresolved distance.
    #[inline]
    pub fn branch(&mut self, condition: Condition) -> Result<u32> {
        let at = self.here();
        self.put(&[0x0f, condition.tail()])?;
        self.immediate32(0)?;
        self.close(at, Kind::Branch, 0)
    }

    /// Writes an unconditional transfer with an unresolved distance.
    #[inline]
    pub fn jump(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xe9])?;
        self.immediate32(0)?;
        self.close(at, Kind::Jump, 0)
    }

    /// Writes an entry into another body with an unresolved distance.
    #[inline]
    pub fn call(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xe8])?;
        self.immediate32(0)?;
        self.close(at, Kind::DirectCall, 0)
    }

    /// Writes an entry through a register.
    #[inline]
    pub fn call_through(&mut self, host: u8, names: u8) -> Result<u32> {
        let at = self.here();
        self.rex(false, 0, 0, host)?;
        self.put(&[0xff])?;
        self.modrm(0b11, 2, host)?;
        self.close(at, Kind::IndirectCall, names)
    }

    /// Writes the answer to a body's caller.
    #[inline]
    pub fn ret(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0xc3])?;
        self.close(at, Kind::Return, 0)
    }

    /// Writes a refusal to go on.
    #[inline]
    pub fn trap(&mut self) -> Result<u32> {
        let at = self.here();
        self.put(&[0x0f, 0x0b])?;
        self.close(at, Kind::Trap, 0)
    }

    /// Refuses a step this assembler has no instruction for.
    #[inline]
    pub fn refuse(&self, what: &str) -> Result<()> {
        let _ = what;
        bail!(Unsupported, "this machine spells no such step")
    }
}
