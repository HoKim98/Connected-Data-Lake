//! The two frontends that read C and C++.
//!
//! The trait they answer is [`::polytime_core::frontend::Frontend`], which is
//! where it belongs: a frontend is one of the design's four axes, and a trait
//! that named its home in one implementor's crate would have every other
//! implementor either depend on this crate or restate it. This file carried
//! its own copy of the trait once, written while the shared one still handed
//! over bytes; the shared one now answers a [`::polyasm_format::ir::Program`]
//! and the copy is dropped rather than left to drift.
//!
//! `Self::Output` is a concrete type, so nothing at this boundary is a `dyn`: a
//! caller holding a [`CFrontend`] gets a [`CIr`] and reads it through the
//! trait's own accessors, monomorphised. `&T` and `Box<T>` implement the trait
//! too, so a caller that does need to hold several differing frontends in one
//! collection still can, `dyn` stays a means of storage and never becomes one
//! of passing.
//!
//! The frontend that reads nothing is `()`, whose `Output` is the program
//! that carries nothing, which is also `()`. No `NoopFrontend` is named,
//! because the unit type already means it.

use ::alloc::{string::String, vec::Vec};
pub use ::polytime_core::frontend::Frontend;
use ::wasm_direct_core::result::Result;

pub use crate::consts::{LANGUAGE_C, LANGUAGE_CXX};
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
            /// [`CIr`], because clang gives this
            /// frontend a syntax tree and the lowering builds steps from it.
            /// There are no bytes until something encodes them. A frontend that
            /// already had a container would answer one that wraps the bytes
            /// instead; both satisfy [`crate::Program`], which is the whole
            /// point of the bound.
            type Output = CIr;

            /// Answers the language this instantiation is generated for, so
            /// the two frontends the macro produces are distinguishable at
            /// run time as well as by type.
            #[inline]
            fn language(&self) -> Option<&str> {
                Some($language.name())
            }

            /// Runs clang over the unit and lowers what it produced.
            ///
            /// The language is the macro's, not a parameter, so a caller cannot
            /// ask a C frontend to read C++: the two are separate types and
            /// the choice is made when the frontend is named.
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
