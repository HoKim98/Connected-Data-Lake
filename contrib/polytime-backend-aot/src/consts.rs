//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Every one of them is the default of a setting of
//! [`crate::AotBackend`]: a tuning value is a constant like any other, so it
//! is declared here and pointed at from the setting rather than written into
//! the setting as a literal.

use ::core::time::Duration;

/// Whether a call naming a record in this image is bound directly.
///
/// True, because an ahead-of-time image holds every callee compiled beside its
/// caller, so a call binds straight to its callee and skips the trampoline a
/// lazy backend leaves behind. It is a flag so the same walk also produces the
/// just-in-time shape and the two compare side by side.
pub const BIND_DIRECT_CALLS: bool = true;

/// Fixed byte size of one call-graph edge.
///
/// Twelve, because an edge is three four-byte numbers: the record the call
/// sits in, the step it sits at, and the callee it reached. The width is
/// fixed so a reader reaches the nth edge by multiplying rather than by
/// walking the ones before it.
pub const EDGE_BYTES: usize = 12;

/// Fixed byte size of the object header.
///
/// Twenty-four, which is what the magic, the version, and the four counts
/// and offsets that follow it occupy. A reader checks the length against this
/// before it reads any of them, so the number is stated once.
pub const HEADER_BYTES: usize = 24;

/// The object magic.
///
/// The four bytes `PAOT`, which is what a reader compares against before it
/// trusts anything else in the file. It is the format's own number, stated
/// once.
pub const MAGIC: [u8; 4] = *b"PAOT";

/// The callee an edge carries on disk where it reached no record.
///
/// This one belongs to the object format: an edge occupies a fixed
/// [`EDGE_BYTES`] on disk and its callee field is four bytes wide for a bound
/// and an unbound call alike, so the absent case takes a spelling in those
/// four bytes. In memory it is [`crate::object::Edge::callee`], an `Option`,
/// and the sentinel lives between the emitting and the reading of those
/// bytes.
pub const NO_RECORD: u32 = u32::MAX;

/// Fixed byte size of one record index entry.
///
/// Twelve, because an entry is three four-byte numbers: the record ordinal,
/// the offset its body sits at, and how long that body is. Fixed for the
/// same reason [`EDGE_BYTES`] is.
pub const RECORD_BYTES: usize = 12;

/// Byte alignment each record's compiled body is placed at.
///
/// Sixteen is the host instruction fetch granularity every target in this
/// tree shares, so every body begins at the start of a fetch line. A cache
/// line would pad every small record for a locality each call gives up
/// anyway.
pub const CODE_ALIGN: u32 = 16;

/// Names how this backend reaches a body.
///
/// "eager", the policy, because a backend is hardware-neutral and the target
/// stays with the machine. It is the one word that distinguishes this policy
/// from the lazy one it is built on.
pub const NAME: &str = "eager";

/// Version stamped into the emitted object.
///
/// One, because the object layout holds exactly one shape. A reader checks it
/// before it trusts an offset, so this rises whenever a field moves.
pub const OBJECT_VERSION: u16 = 1;

/// Whether a lay reports how far it has got.
///
/// False, so a compilation stays quiet until a runner asks for the report.
pub const PROGRESS: bool = false;

/// How many records a lay walks between two progress reports.
///
/// One thousand, so a guest of five thousand records reports five times and a
/// guest of fifty reports once, at its first record.
pub const PROGRESS_EVERY: usize = 1_000;

/// The most records one image carries.
///
/// Two to the twentieth bounds the index a caller sizes before the first
/// record is opened. `wasm-direct-example-polyasm-bench-guest` defines 5582
/// records of the 5588 its image names, and `wasm-direct-python` on the
/// Cranelift lane names 96740, so this ceiling stands an order of magnitude
/// above every guest measured here: a malformed image stops at it and a real
/// one passes.
pub const RECORD_CAPACITY: u32 = 1 << 20;

/// Bytes of scratch one record's compilation is given.
///
/// One mebibyte exceeds the widest record any guest here lowers to, and it
/// bounds by reservation: a byte occupies the scratch once a machine writes
/// it.
pub const RECORD_SCRATCH: usize = 1_048_576;

/// Whether the first record a walk stops ends the compilation.
///
/// False, because a record left out keeps its place as a record: it is
/// stepped where it stands, so one body the machine leaves unspelled costs
/// that body its compilation alone.
pub const STRICT: bool = false;

/// The file name a linked shared object is kept under, inside the directory
/// its parts' stamp names.
pub const LINKED: &str = "module.so";

/// The compiler driver that links every part of a program into one shared
/// object. The driver knows where this host's linker lives and which flavour
/// it is.
pub const LINKER: &str = "cc";

/// What the linker is told about the one object: a shared object the host
/// opens, linking zero start files; `-Bsymbolic` binds the object's own
/// symbols to its own definitions; the stack is marked non-executable and
/// every relocation is bound at load.
pub const LINKER_ARGUMENTS: &[&str] = &[
    "-shared",
    "-nostdlib",
    "-Wl,-Bsymbolic",
    "-Wl,-z,noexecstack",
    "-Wl,-z,now",
];

/// The runtime libraries linked after the parts.
///
/// Code generation spells part of a body as library calls. `-lc` binds the
/// run-time sized `memcpy`, `memmove`, `memcmp` and the trap site's `write`
/// to the C library's default symbol version; `-lgcc` statically carries the
/// compiler helpers for 128-bit integers and float conversions. Both stand on
/// every host `cc` links for.
pub const RUNTIME_LIBRARIES: &[&str] = &["-lc", "-lgcc"];

/// The directory every linked object is kept in, under the stamp of its
/// parts.
///
/// It stands on the build disk: the root filesystem holds every agent's
/// command output, and an object per guest build fills it.
pub const DIRECTORY: &str = "/mnt/build/polytime-aot";

/// The directory on the root filesystem a build of this crate kept its
/// objects in.
///
/// A link sweeps it under the rule [`DIRECTORY`] stands under, so the objects
/// a process left there leave once they stand unread for [`KEPT_FOR`] and the
/// root filesystem keeps its room.
pub const ROOT_FILESYSTEM_DIRECTORY: &str = "/tmp/polytime-aot";

/// How long an entry of [`DIRECTORY`] stands unread before a link removes it.
///
/// 86 400 seconds: a read refreshes the entry, so an object a guest still
/// opens stays, and the object of a build no compilation names again, or the
/// scratch of a link that stopped midway, leaves at the next link.
pub const KEPT_FOR: Duration = Duration::from_secs(86_400);
