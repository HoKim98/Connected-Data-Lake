//! Every constant of this crate.

use ::polytime_core::ir::{Attributes, Families};

/// The families the machine spells beside the integer base: float arithmetic,
/// integer division, bulk memory, the exponential, arrays and matrices. The
/// card serves zero imports, reaches zero records through a register, grows no
/// memory and holds no atomics.
pub(crate) const SPELLS: Families = Families::FLOAT
    .union(Families::DIVIDE)
    .union(Families::MEMORY)
    .union(Families::ELEMENTARY)
    .union(Families::ARRAY)
    .union(Families::MATRIX);

/// The families the device engines carry: bulk memory on the transfer engine,
/// the exponential and arrays on the vector unit, matrices on the DPE.
pub(crate) const ACCELERATES: Families = Families::MEMORY
    .union(Families::ELEMENTARY)
    .union(Families::ARRAY)
    .union(Families::MATRIX);

/// The attributes the machine demands of every record: a stage reaches linear
/// memory with zero bound guards, and a task holds the card until its loops
/// end.
pub(crate) const DEMANDS: Attributes =
    Attributes::BOUNDED_MEMORY.union(Attributes::BOUNDED_LOOPS);

/// The TUC opcode of `SETSFR`, which places one word in a Main or Sub SFR.
pub(crate) const OPCODE_SET: u32 = 2;

/// The TUC opcode of `LOADSFR`, which places an SPM image in the SFR of a
/// unit.
pub(crate) const OPCODE_LOAD: u32 = 4;

/// The TUC opcode of `EXEC`, which runs the units a Main image names.
pub(crate) const OPCODE_EXEC: u32 = 16;

/// The TUC opcode of `WAIT`, which binds a completion to the head of the
/// command ring.
pub(crate) const OPCODE_WAIT: u32 = 17;

/// The TUC opcode of `DMA_W`, whose four operand slots drive the transfer
/// engines of the fused PEs.
pub(crate) const OPCODE_DMA: u32 = 22;

/// The EXEC unit mask of the DPE path: Main fetch, DPE iteration and Main
/// commit.
pub(crate) const MASK_DPE: u16 = 0x27;

/// The EXEC unit mask of the vector path: Main fetch, the vector unit and Main
/// commit.
pub(crate) const MASK_VECTOR: u16 = 0x2b;

/// The `WAIT` selector of an EXEC identifier.
pub(crate) const WAIT_EXEC: u8 = 0;

/// The `WAIT` selector of a DMA tag.
pub(crate) const WAIT_DMA: u8 = 1;

/// The empty operand slot of a `DMA_W`.
pub(crate) const DMA_EMPTY: u64 = 0xffff_ffff;

/// The Main SFR base of the first context.
pub(crate) const MAIN_SFR: u64 = 0xff_1000;

/// The stride between the Main SFR contexts.
pub(crate) const MAIN_STRIDE: u64 = 0x800;

/// The bytes of one Main SFR image.
pub(crate) const MAIN_BYTES: u64 = 1320;

/// The width of a `SETSFR` word in bytes.
pub(crate) const WORD_WIDTH: u64 = 8;
