//! Self-authored no-std Rust, C, and C++ source frontend for PolyASM.
//!
//! Debug source records are transport-neutral correlation metadata. Metrics
//! and telemetry transports, heterogeneous-device selection, and architecture
//! proofs remain downstream concerns; this frontend neither fixes a telemetry
//! protocol nor overrides [`polyasm::property::Current`].

#![no_std]

extern crate alloc;

pub extern crate polyasm;
pub extern crate wasm_direct_core;

macro_rules! scalar_types {
    ($callback:ident) => {
        $callback! {
            F32: false, true, None, "f32", "float";
            F64: false, true, None, "f64", "double";
            I32: true, false, Some(i32::MAX as u64), "i32", "int32_t";
            I64: true, false, Some(i64::MAX as u64), "i64", "int64_t";
            U32: false, false, Some(u32::MAX as u64), "u32", "uint32_t";
            U64: false, false, Some(u64::MAX), "u64", "uint64_t";
        }
    };
}

mod global;
mod ast;
mod consts;
mod emitter;
mod hint;
mod ir;
mod lexer;
mod literal;
mod loop_bound;
mod lowering;
mod options;
mod parser;
mod preprocess;

pub use self::{
    options::CompileOptions,
    preprocess::{Include, IncludeResolver, NoIncludes},
};
pub use polyasm::SourceLanguage;

use polyasm::Module;
use wasm_direct_core::result::Result;

macro_rules! c_family_entries {
    ($($plain:ident / $resolving:ident => $language:ident: $tongue:literal;)+) => {$(
        #[doc = concat!("Compiles one self-contained ", $tongue,
            " translation unit into a PolyASM module.")]
        ///
        /// Every `#include` stays lexical trivia, so the unit may name only
        /// the six scalar spellings the lexer itself keeps as keywords.
        #[inline]
        pub fn $plain(
            source: &str,
            options: CompileOptions,
        ) -> Result<Module> {
            self::$resolving(source, options, &NoIncludes)
        }

        #[doc = concat!("Compiles one ", $tongue, " translation unit, opening")]
        /// every `#include` `resolver` resolves.
        ///
        /// Each opened unit is retained byte-exactly as its own
        /// [`polyasm::Source`] under a debug profile, so `#include` lines and
        /// the units they name are both recoverable.
        #[inline]
        pub fn $resolving<R: IncludeResolver + ?Sized>(
            source: &str,
            options: CompileOptions,
            resolver: &R,
        ) -> Result<Module> {
            self::compile(source, SourceLanguage::$language, options, resolver)
        }
    )+};
}

c_family_entries! {
    compile_c / compile_c_with_includes => C: "C";
    compile_cpp / compile_cpp_with_includes => Cpp: "C++";
}

/// Compiles a dependency-free Rust source unit into a PolyASM module.
///
/// Rust names no preprocessor, so its `#` attributes stay lexical trivia.
#[inline]
pub fn compile_rust(source: &str, options: CompileOptions) -> Result<Module> {
    self::compile(source, SourceLanguage::Rust, options, &NoIncludes)
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "compile_unit",
    level = tracing::Level::INFO,
    skip(source, options, resolver),
    err(Display),
))]
fn compile<R: IncludeResolver + ?Sized>(
    source: &str,
    language: SourceLanguage,
    options: CompileOptions,
    resolver: &R,
) -> Result<Module> {
    let path = match language {
        SourceLanguage::C => "module.c",
        SourceLanguage::Cpp => "module.cpp",
        SourceLanguage::Rust => "module.rs",
    };
    let unit = match language {
        SourceLanguage::C | SourceLanguage::Cpp => {
            self::preprocess::run(source, path, resolver)?
        }
        SourceLanguage::Rust => {
            self::preprocess::Preprocessed::verbatim(source, path)
        }
    };
    let program = self::parser::parse(unit.text(), language)?;
    let program = self::lowering::lower(program, language)?;
    self::emitter::emit(program, &unit, language, options)
}
