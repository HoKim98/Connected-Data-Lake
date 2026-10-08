//! Every constant this crate defines.
//!
//! Three families meet here, and they are sorted together because a reader
//! looking for one value goes straight to it, whichever family it belongs to.
//! A handful are clang's own enumerator values, restated once so that
//! [`crate::clang`] spells zero bare numbers at a call site. A handful more are
//! the placement policy (which register carries what, how wide a frame slot
//! is) stated here rather than inside the lowering so the whole policy is one
//! screen. The rest are the defaults [`crate::Options`] answers when a command
//! line names nothing, because a tuning value is a constant and a constant
//! lives here.
//!
//! Every PolyASM number this crate needs is taken from `polyasm-format` or
//! `polytime-portable` and stated there alone.

use ::polyasm_format::register::Register;

use crate::layout::Scalar;

/// The register an address is computed in when a spelling needs one.
///
/// Fifteen: immediately above [`TEMPORARY_REGISTERS`] counted from
/// [`FIRST_TEMPORARY`], so an address stays clear of the value being stored
/// through it and of every temporary.
pub const ADDRESS_REGISTER: Register = Register::R15;

/// The byte C's `\\b` escape stands for.
///
/// Spelled as its ASCII code, because Rust has no
/// escape for it, and a bare eight in the decoder would say nothing about
/// which control character it is.
pub const ASCII_BACKSPACE: u8 = 8;

/// The byte C's `\\a` escape stands for.
///
/// Named for the same reason [`ASCII_BACKSPACE`] is: Rust has no escape for
/// the alert character, so the decoder would otherwise carry a bare seven.
pub const ASCII_BELL: u8 = 7;

/// The first ASCII decimal digit.
///
/// Subtracting it from a digit byte answers the value that digit carries,
/// which is what the hexadecimal and decimal readers in this frontend do.
pub const ASCII_DIGIT_ZERO: u8 = b'0';

/// The byte C's `\\f` escape stands for.
///
/// Named for the same reason [`ASCII_BACKSPACE`] is.
pub const ASCII_FORM_FEED: u8 = 12;

/// The first ASCII lowercase letter.
///
/// Subtracting it from a lowercase hexadecimal digit and adding
/// [`DECIMAL_DIGIT_COUNT`] answers that digit's value.
pub const ASCII_LOWER_A: u8 = b'a';

/// The byte C's `\\0` escape stands for, and the terminator of a C string.
///
/// Named because a bare zero pushed into a byte buffer says nothing about
/// whether it is a value, a terminator or padding.
pub const ASCII_NUL: u8 = 0;

/// The first ASCII uppercase letter.
///
/// The uppercase counterpart of [`ASCII_LOWER_A`], for the hexadecimal
/// spellings C admits in either case.
pub const ASCII_UPPER_A: u8 = b'A';

/// The byte C's `\\v` escape stands for.
///
/// Named for the same reason [`ASCII_BACKSPACE`] is.
pub const ASCII_VERTICAL_TAB: u8 = 11;

/// How many bits one byte carries.
///
/// Clang answers a field's offset in bits and this frontend places fields at
/// byte offsets, so every conversion between the two divides by this. Named
/// because it is a fact of the machine model rather than a number the
/// lowering picked.
pub const BITS_PER_BYTE: i64 = 8;

/// The guest address the program's read-only data is placed at.
///
/// Sixty-four kibibytes, which is above every page a null dereference reaches
/// and below everything a frame occupies, so an address materialised for a
/// string literal stays distinct from both. It is a constant rather than a
/// relocation because [`::polyasm_format::ir::Program`] carries the bytes of
/// a program's constants and leaves where they land to the frontend.
pub const CONSTANTS_BASE: u64 = 0x1_0000;

/// The C++ standard a `.cpp` unit is read under.
///
/// C++20, the newest standard clang implements completely, so a unit lowers
/// every construct the compiler on the machine understands.
pub const CXX_STANDARD: &str = "c++20";

/// How many digits the decimal notation has.
///
/// A hexadecimal letter's value is its distance from `a` or `A` plus this,
/// because the letters continue where the digits stop.
pub const DECIMAL_DIGIT_COUNT: u32 = 10;

/// How dense a `switch` must be before it becomes a jump table.
///
/// A table costs one slot for every value in the span, so a sparse `switch`
/// spends more image on empty slots than a chain of comparisons spends on
/// steps. Two says the cases must fill at least half the span, which is where
/// the table stops costing more than the chain it replaces.
pub const DENSE_TABLE_RATIO: usize = 2;

/// The clang diagnostic severity at which a parse stops.
///
/// Three, `CXDiagnostic_Error`. A warning lets the parse go on because a C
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

/// The lowest register a temporary is taken from.
///
/// One, so the result register stays out of the temporaries and the value a
/// record is about to answer survives the work that computes the next one.
pub const FIRST_TEMPORARY: Register = Register::R1;

/// The alignment a record's frame is rounded up to.
///
/// Sixteen, which is the widest alignment any scalar this frontend places
/// asks for, so a frame rounded to it holds any object at its natural
/// alignment without the placement knowing which.
pub const FRAME_ALIGNMENT: u32 = 16;

/// The radix a `\\x` escape is read in.
///
/// C's `\\x` escape is hexadecimal by definition of the language, so this is
/// a fact of the source language, and no choice the reader makes.
pub const HEXADECIMAL_RADIX: u32 = 16;

/// The largest aggregate copied inline by one store per word.
///
/// Two hundred and fifty-six bytes: thirty-two register-wide moves, which is
/// past what a structure assignment in ordinary C costs and short of a size
/// where a reader would expect a loop. Above it the copy stops the
/// translation rather than becoming a loop, because a loop the frontend wrote
/// would put instructions in a record beyond what the C spelled.
pub const INLINE_COPY_BYTES: u32 = 256;

/// The most arms one `switch` lowers into a jump table.
///
/// One thousand and twenty-four arms, four kibibytes of table, which is the
/// point past which a dense `switch` costs more to lay out than the chain of
/// comparisons it replaces.
pub const JUMP_TABLE_LIMIT: u32 = 1024;

/// The name this frontend answers for a C translation unit.
pub const LANGUAGE_C: &str = "c";

/// The name this frontend answers for a C++ translation unit.
pub const LANGUAGE_CXX: &str = "c++";

/// The shared objects the clang index API is looked for in, in order.
///
/// A search list rather than one path, because distributions ship `libclang`
/// under a version-stamped soname and often without an unversioned one, so
/// one spelling falls short somewhere. Unversioned names come first so a host
/// that has one is believed, and the versioned ones descend so the newest
/// clang present is preferred.
pub const LIBCLANG_SEARCH: &str = "libclang.so.1:libclang.so:\
                                   libclang-21.so.21:libclang-19.so.19:\
                                   libclang-18.so.1:libclang-18.so";

/// The character separating the candidates of a library search list.
///
/// A colon, following the convention every other search list on this
/// platform uses, so [`LIBCLANG_SEARCH`] reads like a `PATH` and a caller
/// pinning one library writes one entry.
pub const LIBRARY_SEPARATOR: char = ':';

/// The least alignment interning is asked for.
///
/// Every byte is aligned to one, so an alignment below this names zero
/// constraints; raising a request to it keeps the padding loop from dividing
/// by zero and invents no alignment beyond what the caller asked for.
pub const MINIMUM_ALIGNMENT: u32 = 1;

/// The displacement of a place that is addressed by its base alone.
///
/// A register holding a computed address names the object itself, so the
/// load off it steps no further. Zero read honestly is the distance from the
/// base to the object, and no stand-in for an unknown one.
pub const NO_DISPLACEMENT: u32 = 0;

/// [`NO_DISPLACEMENT`] in the width a load and a store carry.
///
/// A displacement is signed on the wire because a place sits below its base
/// at times, so the same distance is declared once in each width rather than
/// converted at every place that builds one.
pub const NO_DISPLACEMENT_SIGNED: i32 = 0;

/// The frame size of a record nothing has yet allocated a frame for.
///
/// A record opens with no frame and the lowering says how many bytes it needs
/// once it has seen the body. An empty frame read honestly is a value, so
/// it is a constant, with no `Option` around it.
pub const NO_FRAME_BYTES: u32 = 0;

/// The step count of a record that has just been opened.
///
/// A record is opened before any of its steps is emitted, so this is the
/// count it truthfully has at that moment, with no stand-in for one that
/// is unknown.
pub const NO_STEPS: u32 = 0;

/// The byte interning writes to reach an alignment boundary.
///
/// Padding stays unread, so its value is arbitrary; zero is named here so that
/// a reader of the constant pool tells padding from data a lowering actually
/// placed.
pub const PADDING_BYTE: u8 = 0;

/// The clang parse options one unit is read under.
///
/// `CXTranslationUnit_KeepGoing`, so a unit whose later declarations depend
/// on an earlier failure still produces the diagnostics that name the first
/// failure rather than stopping at it; the stop is then this frontend's, with
/// clang's own message in it.
pub const PARSE_OPTIONS: u32 = 0x200;

/// What a comparison answers.
///
/// C says a relational operator answers `int`, and answering exactly that
/// (and no wider value that happens to be zero or one) is what makes
/// `sizeof(a < b)` and every conversion around one agree with clang's own
/// reading of the same expression.
pub const PREDICATE: Scalar = Scalar::Integer {
    bytes: 4,
    signed: true,
};

/// The bytes one PolyASM register holds.
///
/// Eight. It is the width every scalar is widened to on the way into a
/// register and the granularity a saved register costs in a frame.
pub const REGISTER_BYTES: u32 = 8;

/// How many locals a record keeps in registers.
///
/// Fourteen, the width of [`crate::global::CALLEE_SAVED`], so the ceiling is
/// the register set itself. Above it a local is given a frame slot instead,
/// which costs a load and a store per use and still lowers.
pub const REGISTER_LOCALS: u8 = 14;

/// The largest object still placed in a register when it is eligible.
///
/// Eight bytes, one register's worth, so the ceiling is [`REGISTER_BYTES`]
/// itself. An object wider than this is a record or an array and lives in
/// the frame whatever else is true of it.
pub const REGISTER_OBJECT_BYTES: u32 = REGISTER_BYTES;

/// The register a record answers its result in.
///
/// Zero, matching where [`::polytime_core::portable::abi`] places the
/// first argument, so a one-argument record that answers its argument moves
/// nothing.
pub const RESULT_REGISTER: Register = Register::R0;

/// The C standard a `.c` unit is read under.
///
/// C17, the last standard with no optional-feature surface, so what a unit
/// means stays the same whichever of clang's C23 features are finished.
pub const STANDARD: &str = "c17";

/// The byte a C string literal is terminated by.
///
/// Clang folds a literal to its characters and stops, so the terminator is
/// appended when the bytes are interned. It is an encoding fact of the C
/// language, and no choice this frontend makes.
pub const STRING_TERMINATOR: u8 = 0;

/// How many registers above [`FIRST_TEMPORARY`] temporaries use.
///
/// Fourteen, which leaves `x1` through `x14` for temporaries: enough that the
/// argument registers serve them between calls, and stopping below
/// [`ADDRESS_REGISTER`].
pub const TEMPORARY_REGISTERS: u8 = 14;

/// The target triple clang lays types out for.
///
/// It decides how wide a `long` is, how a `struct` is padded and what `sizeof`
/// folds to, so it (rather than this crate) is the authority on every C layout
/// question. A sixty-four bit little-endian target with no operating system,
/// matching PolyASM's own pointer width and carrying zero platform headers into
/// the unit.
pub const TRIPLE: &str = "x86_64-unknown-none";

/// The byte a constant image begins every object with.
///
/// C says an object with no initialiser at file scope holds zero, and an
/// object whose initialiser stays unfolded holds the same, so the image is
/// filled with this before any initialiser is written over it.
pub const UNINITIALISED_BYTE: u8 = 0;

/// The name the parser gives a unit that arrived as bytes.
///
/// `unit`, which is what every diagnostic and every stop names, so a caller
/// that translated a buffer and named no file still reads a message with a
/// name in it.
pub const UNIT_NAME: &str = "unit";

/// The clang visitor answer that takes the next sibling.
///
/// One, `CXChildVisit_Continue`. This frontend collects one level at a time
/// and recurses itself, because a callback that recursed would lose its
/// borrow of the collector across the C frames between the levels.
pub const VISIT_CONTINUE: i32 = 1;

/// The clang visitor answer that descends into the child.
///
/// Two, `CXChildVisit_Recurse`. Nothing here answers it; it is declared
/// because a reader of [`VISIT_CONTINUE`] will ask what the alternative is.
pub const VISIT_RECURSE: i32 = 2;
