//! Every constant this crate defines.
//!
//! Isolated here so that a value has one declaration and one place to read why
//! it holds. Every one of them is the default of a flag in [`crate::options`]:
//! a tuning value is a constant like any other, so it is declared here and
//! pointed at from the flag rather than written into the flag as a literal.

/// Whether a call naming a record in this image is bound directly.
///
/// True, because binding is the one thing an ahead-of-time image knows that a
/// just-in-time one cannot, every callee is already compiled, so the trampoline
/// a lazy backend has to leave behind is unnecessary. It is a flag rather than
/// a fact so that the just-in-time shape can be produced from the same walk and
/// the two compared.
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
/// trusts anything else in the file. It is the format's own number, not a
/// choice made here twice.
pub const MAGIC: [u8; 4] = *b"PAOT";

/// The callee an edge carries on disk where it reached no record.
///
/// This one is the object format's, not the program's: an edge occupies a
/// fixed [`EDGE_BYTES`] on disk and its callee field is four bytes wide
/// whether or not a record is bound, so the absent case has to have a
/// spelling in those four bytes. In memory it is
/// [`crate::object::Edge::callee`], an `Option`, and the sentinel exists only
/// between the emitting and the reading of those bytes.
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
/// tree shares, so a body never begins in the middle of a fetch line. It is
/// not a cache line: aligning to one would pad every small record for a
/// locality a call already destroys.
pub const CODE_ALIGN: u32 = 16;

/// Names how this backend reaches a body.
///
/// "eager" and not the target, because a backend is hardware-neutral and has
/// no target to name. It is the one word that distinguishes this policy from
/// the lazy one it is built on.
pub const NAME: &str = "eager";

/// Version stamped into the emitted object.
///
/// One, because the object layout has had exactly one shape. A reader checks
/// it before it trusts an offset, so this rises whenever a field moves.
pub const OBJECT_VERSION: u16 = 1;

/// Records one image may carry.
///
/// Sixty-five thousand five hundred and thirty-six bounds the index a caller
/// has to size before the first record is opened. Four thousand ninety-six
/// stood here first and is described as far past what any guest in this tree
/// carries, which the guests disprove: `demo-guest-epipe-fs` defines 4217
/// records of the 4228 its image names, and `polyasm-bench-guest` defines 5582
/// of 5588, so the old ceiling refused both before a single record is opened.
/// This one is above every guest measured here by an order of magnitude while
/// still being a ceiling, so a malformed image is refused and a real one is
/// not.
pub const RECORD_CAPACITY: u32 = 65_536;

/// Bytes of scratch one record's compilation is given.
///
/// One mebibyte is more than the widest record any guest here lowers to, and
/// it bounds without allocating: what is not written is not
/// occupied.
pub const RECORD_SCRATCH: usize = 1_048_576;

/// Virtual bytes the body of an uncompiled record occupies.
///
/// Two, which is what the one instruction that refuses to be entered frames
/// to: an opcode tag and its terminator. A record left out of one pass still
/// has to be a record, and this is how wide that stand-in is spelled.
pub const STUB_ADVANCE: u16 = 2;

/// Target triple the records are compiled for.
///
/// The host this tree is measured on. A string, because it is carried into
/// an object header for a reader to check, and a
/// reader that disagrees has to be able to say which triple it wanted.
pub const TRIPLE: &str = "x86_64-unknown-linux-gnu";
