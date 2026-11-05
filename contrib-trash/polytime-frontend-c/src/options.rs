//! Every choice one C or C++ translation is made under, named once.
//!
//! Nothing here spells a path, a standard or a target as a literal: every
//! default is a `crate::consts` name, because a tuning value is a constant and
//! a constant lives in one file. What these structs add is the long flag and
//! the environment variable that let one be overridden without a rebuild, and
//! both are fields of [`crate::CFrontend`] and [`crate::CxxFrontend`].

use ::alloc::{format, string::String, vec::Vec};
use ::clap::Args;
use ::polytime_frontend_llvm::LlvmFrontend;

use crate::consts::{
    CLANG, CLANG_STREAM, CODEGEN_FLAGS, CXX_STANDARD, STANDARD, TRIPLE,
    UNIT_NAME,
};

/// The choices one translation is made under.
#[derive(Clone, Debug, Args)]
#[group(id = "polytime-frontend-c")]
pub(crate) struct Options {
    /// The clang program that writes a unit's LLVM bitcode.
    #[arg(
        id = "c-clang",
        long = "c-clang",
        env = "POLYTIME_C_CLANG",
        default_value = CLANG
    )]
    pub(crate) clang: String,

    /// The LLVM frontend that lowers the bitcode clang writes.
    ///
    /// Left off this command line: the LLVM frontend's own defaults lower
    /// the bitcode clang writes, so one flag names one choice.
    #[arg(skip)]
    pub(crate) llvm: LlvmFrontend,

    /// The C standard a `.c` unit is read under.
    #[arg(
        id = "c-standard",
        long = "c-standard",
        env = "POLYTIME_C_STANDARD",
        default_value = STANDARD
    )]
    pub(crate) standard: String,

    /// The C++ standard a `.cpp` unit is read under.
    #[arg(
        id = "c-cxx-standard",
        long = "c-cxx-standard",
        env = "POLYTIME_C_CXX_STANDARD",
        default_value = CXX_STANDARD
    )]
    pub(crate) cxx_standard: String,

    /// The target triple clang lays types out for.
    #[arg(
        id = "c-triple",
        long = "c-triple",
        env = "POLYTIME_C_TRIPLE",
        default_value = TRIPLE
    )]
    pub(crate) triple: String,

    /// One further argument handed to clang, repeatable.
    ///
    /// This is where an include path or a macro definition goes, so a unit
    /// that needs one leaves this file as it is.
    #[arg(id = "c-argument", long = "c-argument", env = "POLYTIME_C_ARGUMENT")]
    pub(crate) arguments: Vec<String>,

    /// The name a unit that arrived as bytes carries in every stop.
    #[arg(
        id = "c-unit-name",
        long = "c-unit-name",
        env = "POLYTIME_C_UNIT_NAME",
        default_value = UNIT_NAME
    )]
    pub(crate) unit_name: String,
}

impl Default for Options {
    /// Answers the compiled-in choice every flag defaults to.
    ///
    /// A runner's command line fills the deployed choices through its own
    /// `clap` struct, which flattens the frontend, and hands them down.
    #[inline]
    fn default() -> Self {
        Self {
            arguments: Vec::new(),
            clang: String::from(CLANG),
            cxx_standard: String::from(CXX_STANDARD),
            llvm: LlvmFrontend::default(),
            standard: String::from(STANDARD),
            triple: String::from(TRIPLE),
            unit_name: String::from(UNIT_NAME),
        }
    }
}

impl Options {
    /// Answers the clang command line one unit of `language` is read under.
    #[must_use]
    pub(crate) fn clang_arguments(
        &self,
        language: crate::frontend::Language,
    ) -> Vec<String> {
        let mut arguments = Vec::with_capacity(self.arguments.len() + 6);
        arguments.push(String::from("-x"));
        arguments.push(String::from(language.clang_name()));
        arguments.push(format!(
            "-std={}",
            match language {
                crate::frontend::Language::C => self.standard.as_str(),
                crate::frontend::Language::Cxx => self.cxx_standard.as_str(),
            }
        ));
        arguments.push(String::from("-target"));
        arguments.push(self.triple.clone());
        arguments.push(String::from("-ffreestanding"));
        arguments.extend(self.arguments.iter().cloned());
        arguments
    }

    /// Answers the clang command line that writes one unit of `language`,
    /// read from standard input, as LLVM bitcode on standard output.
    ///
    /// The unit's own reading ([`Self::clang_arguments`]) and then the
    /// bitcode flags; the language that reading names at its head applies to
    /// the one input, standard input, that closes the line.
    #[must_use]
    pub(crate) fn codegen_arguments(
        &self,
        language: crate::frontend::Language,
    ) -> Vec<String> {
        let mut arguments = self.clang_arguments(language);
        arguments.extend(CODEGEN_FLAGS.iter().copied().map(String::from));
        arguments.push(String::from("-o"));
        arguments.push(String::from(CLANG_STREAM));
        arguments.push(String::from(CLANG_STREAM));
        arguments
    }
}

/// How PolyASM IR is carried on into C code: the last arrow of
/// `source -> PolyASM IR -> target`.
#[derive(Clone, Debug, Default, Args)]
#[group(id = "polytime-frontend-c-target")]
pub(crate) struct TargetOptions {
    /// Whether PolyASM IR is carried on into C code, which the answer then
    /// holds beside the PolyASM IR as its C section.
    #[arg(
        id = "c-target",
        long = "c-target",
        env = "POLYTIME_C_TARGET",
        value_parser = ::clap::builder::FalseyValueParser::new(),
    )]
    pub(crate) target: bool,
}
