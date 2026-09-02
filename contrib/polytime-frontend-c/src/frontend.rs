//! What a compilation asks of this frontend, and the two that answer.
//!
//! # Why this trait and not `polytime_core::frontend::Frontend`
//!
//! That trait is `translate(&self, source, image: &mut [u8]) -> usize`: a
//! frontend hands over **bytes**. It was the right boundary while a frontend
//! was the only thing that produced PolyASM, and it is the wrong one now
//! that [`::polyasm_format::ir::Program`] exists, for two reasons.
//!
//! The first is that it makes encoding a frontend's job. Encoding is the
//! machine's: the operand schema of every opcode, the framing of an
//! instruction and the layout of a container are `polyasm-format`'s, and a
//! frontend that spelled them would be restating an ABI it does not own.
//!
//! The second is that it throws the program away and hands over its shadow.
//! A plugin rewrites steps, a backend walks records, a machine reads one
//! step at a time -- and every one of them would have to decode the bytes
//! back into exactly the structure the frontend had just destroyed.
//! `encoded()` exists on `Program` precisely so that the one pipeline that
//! *does* want bytes end to end can have them without the others paying for
//! it.
//!
//! So the trait here is the one the design names, with the contract as a
//! type bound: `type Output: Program`. A frontend whose IR does not
//! implement `Program` does not compile, which is the fourth principle
//! stated in the type system rather than in prose. It carries the well-known
//! name and no project name, and it belongs in `polytime-core` -- which
//! already depends on `polyasm-format` and so needs no new dependency for
//! it. That is a change outside this crate and is reported rather than made.
//!
//! `Self::Output` is a concrete type, so nothing at this boundary is a
//! `dyn`: a caller holding a [`CFrontend`] gets a [`CIr`] and reads it
//! through the trait's own accessors, monomorphised. `&T` and `Box<T>`
//! implement it too, so a caller that does need to hold several differing
//! frontends in one collection still can -- `dyn` stays a means of storage
//! and never becomes one of passing.
//!
//! The frontend that reads nothing is `()`, whose `Output` is the program
//! that carries nothing, which is also `()`. No `NoopFrontend` is named,
//! because the unit type already means it.

use ::alloc::{boxed::Box, string::String, vec::Vec};
use ::wasm_direct_core::result::Result;

pub use crate::consts::{LANGUAGE_C, LANGUAGE_CXX, LANGUAGE_NONE};
use crate::{CIr, Options, clang::Unit, lower::Lowering};

/// Which of the two languages one unit is read as.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Language {
    /// C.
    C,

    /// C++.
    Cxx,
}

impl Language {
    /// Answers the name clang's `-x` flag takes for this language.
    #[inline]
    #[must_use]
    pub const fn clang_name(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cxx => "c++",
        }
    }

    /// Answers the name this language is known by to the pipeline.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C => LANGUAGE_C,
            Self::Cxx => LANGUAGE_CXX,
        }
    }
}

/// What one compilation asks of a source frontend.
///
/// Two methods and one associated type, because a frontend does one thing:
/// it answers the program a source unit means. `Output` is what that program
/// is stored as, and its bound is the whole contract -- a representation
/// that does not implement [`crate::Program`] cannot be a frontend's answer.
pub trait Frontend {
    /// The representation this frontend builds.
    type Output: crate::Program;

    /// Names the language this frontend accepts.
    fn language(&self) -> &str;

    /// Answers the PolyASM program one source unit means.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the source does not parse, or where it carries a
    /// construct this frontend has no PolyASM spelling for.
    fn translate(&self, source: &[u8]) -> Result<Self::Output>;
}

impl Frontend for () {
    /// The program that carries nothing, which is also `()`.
    type Output = ();

    /// Answers [`LANGUAGE_NONE`], because a frontend that accepts no language
    /// must not claim one -- a caller dispatching on the name would
    /// otherwise route a unit here to have it discarded.
    #[inline]
    fn language(&self) -> &str {
        LANGUAGE_NONE
    }

    /// Answers the empty program rather than refusing, so a pipeline assembled
    /// without a frontend fails where the program is run and not where it is
    /// built.
    #[inline]
    fn translate(&self, _source: &[u8]) -> Result<Self::Output> {
        Ok(())
    }
}

impl<T: Frontend + ?Sized> Frontend for &T {
    /// The borrowed frontend's own program, unchanged: a borrow adds no
    /// representation of its own.
    type Output = T::Output;

    /// Forwards to the borrowed frontend.
    #[inline]
    fn language(&self) -> &str {
        (**self).language()
    }

    /// Forwards to the borrowed frontend, so a shared borrow can stand wherever
    /// a frontend is asked for.
    #[inline]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        (**self).translate(source)
    }
}

impl<T: Frontend + ?Sized> Frontend for Box<T> {
    /// The boxed frontend's own program, unchanged.
    type Output = T::Output;

    /// Forwards to the boxed frontend.
    #[inline]
    fn language(&self) -> &str {
        (**self).language()
    }

    /// Forwards to the boxed frontend. With this and the borrow above, `dyn`
    /// stays a means of storage: a collection of unlike frontends is held
    /// boxed and each one is still passed on by generic parameter.
    #[inline]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        (**self).translate(source)
    }
}

/// The C frontend.
#[derive(Clone, Debug, Default)]
pub struct CFrontend {
    options: Options,
}

/// The C++ frontend.
#[derive(Clone, Debug, Default)]
pub struct CxxFrontend {
    options: Options,
}

/// Reads one source buffer into a program.
///
/// # Errors
///
/// Answers `Err` where clang refuses the source or where a construct has no
/// PolyASM spelling.
pub fn translate(
    options: &Options,
    language: Language,
    source: &[u8],
) -> Result<CIr> {
    let arguments: Vec<String> = options.clang_arguments(language);
    let name = ::alloc::format!(
        "{}.{}",
        options.unit_name,
        match language {
            Language::C => "c",
            Language::Cxx => "cpp",
        }
    );
    let unit = Unit::parse(&options.libclang, &name, source, &arguments)?;
    Lowering::new(&unit, options, source).run(language)
}

macro_rules! frontend {
    ($name:ident, $language:expr, $documentation:literal) => {
        impl $name {
            #[doc = $documentation]
            #[inline]
            #[must_use]
            pub const fn new(options: Options) -> Self {
                Self { options }
            }

            /// Answers the choices this frontend translates under.
            #[inline]
            #[must_use]
            pub const fn options(&self) -> &Options {
                &self.options
            }
        }

        impl Frontend for $name {
            /// The representation this frontend builds.
            ///
            /// [`CIr`] rather than a container, because clang gives this
            /// frontend a syntax tree and the lowering builds steps from it
            /// -- there are no bytes until something encodes them. A
            /// frontend that already had a container would answer
            /// one that wraps the bytes instead; both satisfy
            /// [`crate::Program`], which is the whole point of the bound.
            type Output = CIr;

            /// Answers the language this instantiation was generated for, so
            /// the two frontends the macro produces are distinguishable at
            /// run time as well as by type.
            #[inline]
            fn language(&self) -> &str {
                $language.name()
            }

            /// Runs clang over the unit and lowers what it produced.
            ///
            /// The language is the macro's, not a parameter, so a caller cannot
            /// ask a C frontend to read C++: the two are separate types and
            /// the choice was made when the frontend was named.
            #[cfg_attr(feature = "tracing", ::tracing::instrument(
                                                name = "c_translate",
                                                level = ::tracing::Level::INFO,
                                                skip(self, source),
                                                err(Display),
                                            ))]
            fn translate(&self, source: &[u8]) -> Result<CIr> {
                translate(&self.options, $language, source)
            }
        }
    };
}

frontend!(
    CFrontend,
    Language::C,
    "Answers a C frontend that translates under the given choices."
);
frontend!(
    CxxFrontend,
    Language::Cxx,
    "Answers a C++ frontend that translates under the given choices."
);
