//! Every constant this crate defines.
//!
//! Three families meet here, and they are sorted together rather than apart
//! because a reader looking for one value should not first have to decide
//! which family it belongs to. A handful are clang's own enumerator values,
//! restated once so that [`crate::clang`] never spells a bare number at a
//! call site. A handful more are the placement policy -- which register
//! carries what, how wide a frame slot is -- stated here rather than inside
//! the lowering so the whole policy is one screen. The rest are the defaults
//! [`crate::Options`] parses when a command line names nothing, because a
//! tuning value is a constant and a constant lives here.
//!
//! Every PolyASM number this crate needs is taken from `polyasm-format` or
//! `polytime-portable` and is never restated here.

use crate::layout::Scalar;

/// The register an address is computed in when a spelling needs one.
///
/// Fifteen: immediately above [`TEMPORARY_REGISTERS`] counted from
/// [`FIRST_TEMPORARY`], so an address never competes with the value being
/// stored through it and never overlaps a temporary.
pub const ADDRESS_REGISTER: u8 = 15;

/// The guest address the program's read-only data is placed at.
///
/// Sixty-four kibibytes, which is above any page a null dereference would
/// reach and below anything a frame occupies, so an address materialised for
/// a string literal is never confusable with either. It is a constant and
/// not a relocation because [`::polyasm_format::ir::Program`] carries the
/// bytes of a program's constants but says nothing about where they land.
pub const CONSTANTS_BASE: u64 = 0x1_0000;

/// The C++ standard a `.cpp` unit is read under.
///
/// C++20, the newest standard clang implements completely, so a unit is not
/// refused for a construct the compiler on the machine already understands.
pub const CXX_STANDARD: &str = "c++20";

/// The clang diagnostic severity at which a parse is refused.
///
/// Three, `CXDiagnostic_Error`. A warning is not a refusal because a C
/// translation unit that warns still has one meaning, and a fatal diagnostic
/// is four and so is caught by the same comparison.
pub const DIAGNOSTIC_ERROR: i32 = 3;

/// The name of the function a run is entered at, where the unit defines one.
///
/// `main`, because that is the name C gives an entry and because a unit that
/// defines no `main` keeps [`ENTRY_RECORD`] and so still has an entry.
pub const ENTRY_NAME: &str = "main";

/// The record a run of the built program is entered at when the unit names
/// no [`ENTRY_NAME`].
///
/// Zero, the first record, which is the first definition the unit carries.
pub const ENTRY_RECORD: u32 = 0;

/// The clang evaluation kind that answers a double.
///
/// Two, `CXEval_Float`, which is the answer for every floating constant
/// expression whatever its written width.
pub const EVALUATION_FLOAT: i32 = 2;

/// The clang evaluation kind that answers an integer.
///
/// One, `CXEval_Int`, which is the answer for an integer literal, an
/// enumerator, a `sizeof` and any other integral constant expression, so
/// reading it is how this frontend avoids implementing C's own constant
/// folding.
pub const EVALUATION_INT: i32 = 1;

/// The clang evaluation kind that answers the bytes of a string literal.
///
/// Four, `CXEval_StrLiteral`.
pub const EVALUATION_STR_LIT: i32 = 4;

/// The lowest register a temporary may be taken from.
///
/// One, so the result register is never chosen for a temporary and the value
/// a record is about to answer is never overwritten by the work that
/// computes the next one.
pub const FIRST_TEMPORARY: u8 = 1;

/// The alignment a record's frame is rounded up to.
///
/// Sixteen, which is the widest alignment any scalar this frontend places
/// asks for, so a frame rounded to it can hold any object at its natural
/// alignment without the placement having to know which.
pub const FRAME_ALIGNMENT: u32 = 16;

/// The largest aggregate copied inline by one store per word.
///
/// Two hundred and fifty-six bytes: thirty-two register-wide moves, which is
/// past what a structure assignment in ordinary C costs and short of a size
/// where a reader would expect a loop. Above it the copy is refused rather
/// than turned into a loop, because a loop the frontend wrote would put
/// instructions in a record that the C never spelled.
pub const INLINE_COPY_BYTES: u32 = 256;

/// The most arms one `switch` may lower into a jump table.
///
/// One thousand and twenty-four arms, four kibibytes of table, which is the
/// point past which a dense `switch` costs more to lay out than the chain of
/// comparisons it replaces.
pub const JUMP_TABLE_LIMIT: u32 = 1024;

/// The name this frontend answers for a C translation unit.
pub const LANGUAGE_C: &str = "c";

/// The name this frontend answers for a C++ translation unit.
pub const LANGUAGE_CXX: &str = "c++";

/// The name the frontend that reads nothing answers.
///
/// The empty string, because a frontend that accepts no language should not
/// claim one, and no source unit is written in a language with no name.
pub const LANGUAGE_NONE: &str = "";

/// The shared objects the clang index API is looked for in, in order.
///
/// A search list rather than one path, because distributions ship
/// `libclang` under a version-stamped soname and often no unversioned one,
/// so a single spelling that works everywhere does not exist. Unversioned
/// names come first so a host that has one is believed, and the versioned
/// ones descend so the newest clang present is preferred.
pub const LIBCLANG_SEARCH: &str = "libclang.so.1:libclang.so:\
                                   libclang-21.so.21:libclang-19.so.19:\
                                   libclang-18.so.1:libclang-18.so";

/// The character separating the candidates of a library search list.
///
/// A colon, following the convention every other search list on this
/// platform uses, so [`LIBCLANG_SEARCH`] reads like a `PATH` and a caller
/// pinning one library writes one entry.
pub const LIBRARY_SEPARATOR: char = ':';

/// The record ordinal that names no record.
///
/// `u32::MAX`, the same sentinel [`::polyasm_format::ir::NO_STEP`] uses for
/// a step, spelled separately because one is a record and the other is a
/// step and a reader should not have to know they coincide.
pub const NO_RECORD: u32 = u32::MAX;

/// The clang parse options one unit is read under.
///
/// `CXTranslationUnit_KeepGoing`, so a unit whose later declarations depend
/// on an earlier failure still produces the diagnostics that name the first
/// failure rather than stopping at it; the refusal is then this frontend's,
/// with clang's own message in it.
pub const PARSE_OPTIONS: u32 = 0x200;

/// What a comparison answers.
///
/// C says a relational operator answers `int`, and answering exactly that --
/// rather than a wider value that happens to be zero or one -- is what makes
/// `sizeof(a < b)` and every conversion around one agree with clang's own
/// reading of the same expression.
pub const PREDICATE: Scalar = Scalar::Integer {
    bytes: 4,
    signed: true,
};

/// The most steps one record may carry before the unit is refused.
///
/// A million, which no C function a person wrote reaches and which an
/// unrolled initialiser can pass in one line. It is a guard against building
/// a record no machine could lay out, refused at the site rather than
/// discovered by a machine much later.
pub const RECORD_STEP_LIMIT: u32 = 1_000_000;

/// The bytes one PolyASM register holds.
///
/// Eight. It is the width every scalar is widened to on the way into a
/// register and the granularity a saved register costs in a frame.
pub const REGISTER_BYTES: u32 = 8;

/// How many locals a record may keep in registers.
///
/// Fourteen, the width of [`crate::global::CALLEE_SAVED`], so the ceiling is
/// the register set and not a guess. Above it a local is given a frame slot
/// instead, which costs a load and a store per use and never a refusal.
pub const REGISTER_LOCALS: u8 = 14;

/// The largest object still placed in a register when it is eligible.
///
/// Eight bytes, one register's worth, so the ceiling is
/// [`REGISTER_BYTES`] and never a second opinion about it. An object wider
/// than this is a record or an array and lives in the frame whatever else is
/// true of it.
pub const REGISTER_OBJECT_BYTES: u32 = REGISTER_BYTES;

/// The register a record answers its result in.
///
/// Zero, matching where [`::polytime_portable::portable::abi`] places the
/// first argument, so a one-argument record that answers its argument moves
/// nothing.
pub const RESULT_REGISTER: u8 = 0;

/// The C standard a `.c` unit is read under.
///
/// C17, the last standard with no optional-feature surface, so what a unit
/// means does not depend on which of clang's C23 features are finished.
pub const STANDARD: &str = "c17";

/// How many registers above [`FIRST_TEMPORARY`] temporaries may use.
///
/// Fourteen, which leaves `x1` through `x14` for temporaries: enough that
/// the argument registers are usable for them between calls, and stopping
/// below [`ADDRESS_REGISTER`].
pub const TEMPORARY_REGISTERS: u8 = 14;

/// The key the object a member function was entered with is held under.
///
/// Clang gives `this` no declaration cursor of its own, so it has no
/// identity to key by and needs one that no real declaration can collide
/// with. Both halves are `u32::MAX`: a hash and a byte offset that together
/// name nothing clang would ever answer.
pub const THIS: (u32, u32) = (u32::MAX, u32::MAX);

/// The target triple clang lays types out for.
///
/// It decides how wide a `long` is, how a `struct` is padded and what
/// `sizeof` folds to, so it -- and not this crate -- is the authority on
/// every C layout question. A sixty-four bit little-endian target with no
/// operating system, matching PolyASM's own pointer width and carrying no
/// platform's headers into the unit.
pub const TRIPLE: &str = "x86_64-unknown-none";

/// The name the parser gives a unit that arrived as bytes.
///
/// `unit`, which is what every diagnostic and every refusal names, so a
/// caller that translated a buffer rather than a file still reads a message
/// with a name in it.
pub const UNIT_NAME: &str = "unit";

/// The clang visitor answer that takes the next sibling.
///
/// One, `CXChildVisit_Continue`. This frontend collects one level at a time
/// and recurses itself, because a callback that recursed could not carry a
/// borrow of the collector across the C frames between the levels.
pub const VISIT_CONTINUE: i32 = 1;

/// The clang visitor answer that descends into the child.
///
/// Two, `CXChildVisit_Recurse`. Nothing here answers it; it is declared
/// because a reader of [`VISIT_CONTINUE`] will ask what the alternative was.
pub const VISIT_RECURSE: i32 = 2;
