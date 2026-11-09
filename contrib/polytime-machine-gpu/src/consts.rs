//! Every constant of this crate.

use ::polyasm_plugin_matrix as matrix;
use ::polytime_core::ir::{Attributes, Families};

/// The families the machine spells beside the integer base: every family
/// apart from `HOST`, since a running kernel reaches zero imports, and apart
/// from the tables, the passive data segments and the waits.
pub(crate) const SPELLS: Families = Families::all()
    .difference(Families::HOST.union(Families::TABLE))
    .difference(Families::SEGMENT.union(Families::WAIT));

/// The families the lanes of a block share: bulk copies and fills.
pub(crate) const ACCELERATES: Families = Families::MEMORY;

/// The namespaces of the extension sets the lanes of a block carry.
pub(crate) const EXTENSIONS: &[&str] = &[matrix::consts::NAMESPACE];

/// The attributes the machine demands of every record: the kernel reaches
/// linear memory with zero bound guards, and a launch holds the device until
/// its loops end.
pub(crate) const DEMANDS: Attributes =
    Attributes::BOUNDED_MEMORY.union(Attributes::BOUNDED_LOOPS);

/// The head of the module: the PTX ISA, the architecture and the width of an
/// address.
pub(crate) const HEAD: &str = ".version 7.0\n.target sm_70\n.address_size 64\n";

/// The words of eight bytes the shared array of the block spans: the
/// addresses of linear memory, of the globals and of the exchange area, the
/// site of the task, and the nine operands of the widest task.
pub(crate) const SHARED: u64 = 13;

/// The byte of the shared array holding the address of linear memory.
pub(crate) const MEMORY: u64 = 0;

/// The byte of the shared array holding the address of the globals.
pub(crate) const GLOBALS: u64 = 8;

/// The byte of the shared array holding the address of the exchange area.
pub(crate) const EXCHANGE: u64 = 16;

/// The byte of the shared array holding the site of the task the lanes
/// share, zero for the end of the run.
pub(crate) const TASK: u64 = 24;

/// The byte of the shared array holding the first operand of the task, each
/// operand eight bytes past the one before.
pub(crate) const OPERANDS: u64 = 32;

/// The lanes of the block a run of `Environment::enter` spans: one warp.
pub(crate) const LANES: u32 = 32;

/// The bit where the regions of a run start: linear memory, the globals and
/// the exchange area hold the regions 1, 2 and 3.
pub(crate) const REGION: u32 = 40;

/// The bounds a trapping truncation of a 32-bit float lies strictly between,
/// for the integers of 32 bits signed and unsigned and of 64 bits signed and
/// unsigned: the largest float at or below the least integer less one, and
/// the least float above the greatest integer.
pub(crate) const BOUNDS_F32: [[f32; 2]; 4] = [
    [-2_147_483_904.0, 2_147_483_648.0],
    [-1.0, 4_294_967_296.0],
    [-9_223_373_136_366_403_584.0, 9_223_372_036_854_775_808.0],
    [-1.0, 18_446_744_073_709_551_616.0],
];

/// The bounds a trapping truncation of a 64-bit float lies strictly between,
/// in the order of `BOUNDS_F32`.
pub(crate) const BOUNDS_F64: [[f64; 2]; 4] = [
    [-2_147_483_649.0, 2_147_483_648.0],
    [-1.0, 4_294_967_296.0],
    [-9_223_372_036_854_777_856.0, 9_223_372_036_854_775_808.0],
    [-1.0, 18_446_744_073_709_551_616.0],
];
