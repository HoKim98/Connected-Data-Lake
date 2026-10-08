//! The trait interfaces every other polytime crate meets through.
//!
//! Four boundaries live here, one per arrow of
//! `.poly -> Frontend -> Plugins -> Backend -> Machine -> emit`. A
//! [`frontend::Frontend`] turns source into PolyASM IR, a [`plugin::Plugin`]
//! verifies that IR and may rewrite it, a [`backend::Backend`] turns it into
//! ahead-of-time, just-in-time or interpreted execution, and a
//! [`machine::Machine`] turns it into machine-dependent IR and emits. The
//! first three never name one another, so a lowering cannot reach into a
//! plugin and a plugin cannot reach into a code generator; a plugin may not
//! name [`machine::Machine`] at all, and meets the target through
//! [`capability::Capabilities`] alone.
//!
//! The plugin boundary is two traits rather than one, because verifying and
//! rewriting are different jobs. [`plugin::Guard`] is the read half and names
//! no IR; `plugin::Plugin<Ir>: Guard` adds the rewrite. Every
//! [`backend::Backend`] method takes a `Guard`, since no backend rewrites
//! anything, and only the code that assembles plugins ever names the IR type.
//!
//! Two of those boundaries have a second name beside them.
//! [`environment::Environment`] is a running guest's state (its memory, its
//! registers, entering a body and reaching the host), and [`machine::Machine`]
//! is that trait plus emission, in that direction, so a backend which
//! interprets takes the supertrait and says in its signature that it emits
//! nothing. `capabilities` is declared on the supertrait alone and inherited,
//! because declaring it on both would leave every call site with two
//! candidates. [`placement::Placement`] is which machine one record runs on,
//! because one image is meant to reach every device that is present and the
//! unit of that choice is a body.
//!
//! Every boundary is answered by a no-op implementation here as well as by a
//! real one elsewhere, so a runtime that has not turned something on names
//! the no-op, with no `cfg` asking whether it exists. Where that
//! implementation carries no state it is the unit type itself, because `()`
//! means "nothing", and inventing a `Noop*` name beside it would be a
//! second spelling for the same thing.
//!
//! Every boundary also carries `&mut T` and `Box<T>` implementations, which
//! are what keep `dyn` a means of storage rather than one of passing: a
//! collection of unlike stages is held as trait objects, and each one is
//! still handed on by generic parameter and monomorphised.
//!
//! One concrete type lives here beside the traits. [`ir::Image`] is a finished
//! `.poly` container read as the [`::polyasm_format::ir::Program`] it spells,
//! and it is shared because every frontend that ends with a container needs
//! exactly it, a copy per frontend would be a second reading of the container
//! format.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`,
//! and anything said is said through `tracing` behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![feature(const_convert)]
#![feature(const_trait_impl)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

/// Answers a refusal that states its words and its place, without returning.
///
/// `wasm_direct_core::error::bail!` states its own words now: to a `tracing`
/// event where one is linked, to standard error where `std` is linked and
/// `tracing` is not. This does not defer to it, and that is a decision the
/// feature graph makes rather than a preference.
///
/// Which arm that macro takes follows `wasm-direct-core`'s own `std`, and the
/// `std` of *this* crate does not name it: `polytime-core/std` is
/// `polyasm-format/std` and `wasm-direct-core/foreign-lang-items`, so a
/// `cargo tree -p polytime-core --features std -e features -i
/// wasm-direct-core` finds `wasm-direct-core feature "std"` zero times. A
/// hosted build of this crate on its own would therefore take the silent arm.
/// Deferring here would trade a refusal that speaks in every hosted build for
/// one that speaks only where some other crate happened to ask for it.
///
/// Its sibling in `wasm-direct-dylib-polytime` defers, because that crate's
/// `std` names `wasm-direct-core/std` outright and the arm follows its own
/// feature. Two crates, two answers, and the graph decides which.
///
/// Nothing is said twice: the value is built with `Error::from_kind`, which
/// is the constructor that states nothing, and never with the one that does.
///
/// [`::core::panic::Location::caller`] is read at the expansion site rather
/// than through a `#[track_caller]` helper, so the coordinate names the branch
/// that refused and not one line every branch shares.
///
/// A build with no `std` states nothing, because there is no stream to state
/// it on. The words are still written at the call site and still checked by
/// the compiler, so the two builds cannot drift into refusing for different
/// reasons.
macro_rules! refused {
    ($kind:ident, $($arg:tt)*) => {{
        $crate::stated($crate::Stated {
            origin: ::core::panic::Location::caller(),
            words: ::core::format_args!($($arg)*),
        });
        ::wasm_direct_core::error::Error::from_kind(
            ::wasm_direct_core::error::ErrorKind::$kind,
        )
    }};
}

/// Breaks the procedure with a refusal that states its words and its place.
///
/// The propagating half of [`refused`], and the same text: a refusal cannot
/// say one thing where it is returned and another where it is held.
macro_rules! refuse {
    ($($arg:tt)*) => {
        return ::core::result::Result::Err(refused!($($arg)*))
    };
}

/// One refusal's words and the place they were written at.
pub(crate) struct Stated<'words> {
    /// The place in this tree that refused.
    pub origin: &'static ::core::panic::Location<'static>,
    /// What it said, formatted at the call site.
    pub words: ::core::fmt::Arguments<'words>,
}

/// States one refusal as an event a subscriber may hold.
///
/// The words go to `tracing` and to nothing else: a stream written to
/// directly is a second road out of this tree that no build can turn off,
/// and a measurement that captures standard error would read it as the
/// program's own answer.
#[cfg(feature = "tracing")]
#[inline]
pub(crate) fn stated(stated: Stated<'_>) {
    let Stated { origin, words } = stated;
    ::tracing::error!("polytime-core: {words}, refused at {origin}");
}

/// Answers the same call on a build that links no subscriber to state them to.
///
/// The words are still written at the call site and still type-checked, so a
/// build without `tracing` and one with it refuse in the same places for the
/// same stated reasons, and only one of them has somewhere to say it.
///
/// Both halves are still read out here, which is what keeps the two arms
/// agreeing that a refusal carries them: a build that only ever wrote them
/// would have the compiler report them as fields nothing reads, and the
/// report would be right.
#[cfg(not(feature = "tracing"))]
#[inline]
pub(crate) fn stated(stated: Stated<'_>) {
    let Stated {
        origin: _origin,
        words: _words,
    } = stated;
}

pub mod consts;
pub mod elementary;
mod global;

pub mod backend;
pub mod capability;
pub mod environment;
pub mod frontend;
pub mod geometry;
pub mod ir;
pub mod machine;
pub mod observe;
pub mod operator;
pub mod packet;
pub mod placement;
pub mod plugin;
pub mod portable;

pub use ::wasm_direct_core::result::Result;
