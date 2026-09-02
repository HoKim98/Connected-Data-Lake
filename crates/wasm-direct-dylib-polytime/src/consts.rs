//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Each is either the default of a flag in
//! [`crate::PolytimeEngineBuilder`] or a budget the second emitter sizes a
//! caller-lent buffer from, and a budget is a constant like any other, so it
//! is declared here and pointed at rather than written into the code as a
//! literal.

use crate::emitter::Emitter;

/// The emitter a build that was asked for nothing compiles a guest with.
///
/// [`Emitter::Jit`], because every number recorded for this engine was taken
/// from that lowering. A default naming the other one would make an
/// unqualified run measure something no recorded number came from, which is
/// the single change this option exists to avoid.
pub(crate) const DEFAULT_EMITTER: Emitter = Emitter::Jit;

/// Bytes of instruction room the second emitter lends per record.
///
/// The machine that emits under [`Emitter::MachineHost`] allocates nothing
/// and grows nothing, so the whole image's code buffer is sized before the
/// walk starts and a record that runs past its share fails the walk rather
/// than reallocating. Four kibibytes is the order one record of the guests
/// measured here already compiles to, and being generous costs address space
/// rather than time: the buffer is written from its start, so pages past what
/// was emitted are never touched.
#[cfg(feature = "runtime-jit")]
pub(crate) const MACHINE_HOST_CODE_BYTES_PER_RECORD: usize = 1 << 12;

/// Instruction-map entries the second emitter lends per record.
///
/// The map carries one entry per emitted host instruction, which is what a
/// transfer inside a record resolves through. It is counted in entries rather
/// than bytes because the machine indexes it, and a quarter of the code
/// budget holds a body whose instructions average four bytes -- shorter than
/// any transfer this emitter writes, so the map runs out no sooner than the
/// code it describes.
#[cfg(feature = "runtime-jit")]
pub(crate) const MACHINE_HOST_MAP_ENTRIES_PER_RECORD: usize = 1 << 10;

/// Unresolved call sites the second emitter lends per record.
///
/// A call is left pending until every record is closed, because records are
/// emitted in whatever order the walk reaches them. The budget is per record
/// rather than per image so that the table grows with the call graph it has
/// to hold.
#[cfg(feature = "runtime-jit")]
pub(crate) const MACHINE_HOST_PENDING_ENTRIES_PER_RECORD: usize = 1 << 4;

/// The register file width the second emitter walks a record against.
///
/// The PolyASM specification's own number, read from `polyasm-format` rather
/// than restated: a register set is carried as one `u32` of bits, so exactly
/// this many registers per bank can be named and a walk given fewer would
/// refuse bodies the format allows.
#[cfg(feature = "runtime-jit")]
pub(crate) const MACHINE_HOST_REGISTERS: usize =
    ::polyasm_format::executable::REGISTER_SET_WIDTH;
