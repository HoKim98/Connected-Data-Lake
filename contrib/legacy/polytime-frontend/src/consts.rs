//! Every constant this crate defines.
//!
//! The frontend has no tunables of its own beyond three: the width of a
//! static frame slot, the two operator precedence tables that separate the C
//! grammar from the Rust grammar, and the two preprocessor recursion caps.
//! They are gathered here so a language difference or a resource ceiling can
//! be read as data instead of being hunted through the parser.

use crate::parser::expression::{
    Precedence, additive_operator, bit_and_operator, bit_or_operator,
    bit_xor_operator, comparison_operator, equality_operator,
    multiplicative_operator, relational_operator, shift_operator,
};

/// The binary operator precedence ladder the C and C++ grammars are parsed on.
///
/// Each entry is one precedence level, loosest binding first, so the parser
/// climbs the slice to reach tighter operators; `associative` says whether a
/// level may chain a second operator of the same level without parentheses.
///
/// C and C++ separate equality from relational, and both levels chain, so the
/// ladder carries `equality_operator` and `relational_operator` as two
/// entries that are each associative. That is the one structural difference
/// from [`RUST_PRECEDENCE`], and it is why the two tables exist rather than
/// one shared table with a language flag.
pub(crate) const C_PRECEDENCE: &[Precedence] = &[
    Precedence {
        associative: true,
        operator: bit_or_operator,
    },
    Precedence {
        associative: true,
        operator: bit_xor_operator,
    },
    Precedence {
        associative: true,
        operator: bit_and_operator,
    },
    Precedence {
        associative: true,
        operator: equality_operator,
    },
    Precedence {
        associative: true,
        operator: relational_operator,
    },
    Precedence {
        associative: true,
        operator: shift_operator,
    },
    Precedence {
        associative: true,
        operator: additive_operator,
    },
    Precedence {
        associative: true,
        operator: multiplicative_operator,
    },
];

/// The macro re-entries one logical line may request before it fails closed.
///
/// A self-referential macro expands forever, so this budget is what turns a
/// non-terminating expansion into a diagnostic. It is spent per logical line
/// and set at 2^20, which no legitimate expansion approaches and which still
/// bounds the work one bad line can cost to something a compile can absorb.
pub(crate) const MAX_EXPANSIONS: usize = 1 << 20;

/// The `#include` nesting the preprocessor opens before it fails closed.
///
/// Include cycles are not detectable up front, so the depth counter is what
/// terminates them. Sixty-four is far above any hand-written include chain
/// while still being shallow enough that the recursion cannot exhaust the
/// host stack before the check fires.
pub(crate) const MAX_INCLUDE_DEPTH: usize = 64;

/// The binary operator precedence ladder the Rust grammar is parsed on.
///
/// The shape matches [`C_PRECEDENCE`] -- one entry per level, loosest binding
/// first -- and differs in exactly one place: Rust joins equality and
/// relational into a single `comparison_operator` level, and that level is
/// marked non-associative because Rust rejects a chained comparison rather
/// than folding it left. Keeping the two ladders as separate data is what
/// lets the same parser accept both grammars without a language test in the
/// climbing loop.
pub(crate) const RUST_PRECEDENCE: &[Precedence] = &[
    Precedence {
        associative: true,
        operator: bit_or_operator,
    },
    Precedence {
        associative: true,
        operator: bit_xor_operator,
    },
    Precedence {
        associative: true,
        operator: bit_and_operator,
    },
    Precedence {
        associative: false,
        operator: comparison_operator,
    },
    Precedence {
        associative: true,
        operator: shift_operator,
    },
    Precedence {
        associative: true,
        operator: additive_operator,
    },
    Precedence {
        associative: true,
        operator: multiplicative_operator,
    },
];

/// The bytes one address-taken name reserves in the module-wide static frame.
///
/// Eight bytes is the widest scalar the frontend lowers, so a uniform
/// eight-byte slot keeps every scalar naturally aligned whatever its own
/// width is. That uniformity is what makes a slot access a single
/// fixed-address load or store on every lane: the offset is the slot index
/// scaled by a constant, with no per-type alignment fixup in between.
pub(crate) const SLOT_BYTES: u32 = 8;
