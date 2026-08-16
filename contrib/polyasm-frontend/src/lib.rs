//! LALRPOP-generated no-std Rust, C, and C++ source frontend for PolyASM.
//!
//! Debug source records are transport-neutral correlation metadata. Metrics
//! and telemetry transports, heterogeneous-device selection, and architecture
//! proofs remain downstream concerns; this frontend neither fixes a telemetry
//! protocol nor overrides [`polyasm::property::Current`].

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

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

mod ast;
mod emitter;
mod hint;
mod ir;
mod lexer;
mod literal;
mod loop_bound;
mod lowering;
mod options;
mod parser;

pub use self::options::CompileOptions;
pub use polyasm::SourceLanguage;

use polyasm::Module;
use wasm_direct_core::result::Result;

/// Compiles a dependency-free C translation unit into a PolyASM module.
pub fn compile_c(source: &str, options: CompileOptions) -> Result<Module> {
    self::compile(source, SourceLanguage::C, options)
}

/// Compiles a dependency-free C++ translation unit into a PolyASM module.
pub fn compile_cpp(source: &str, options: CompileOptions) -> Result<Module> {
    self::compile(source, SourceLanguage::Cpp, options)
}

/// Compiles a dependency-free Rust source unit into a PolyASM module.
pub fn compile_rust(source: &str, options: CompileOptions) -> Result<Module> {
    self::compile(source, SourceLanguage::Rust, options)
}

fn compile(
    source: &str,
    language: SourceLanguage,
    options: CompileOptions,
) -> Result<Module> {
    let program = self::parser::parse(source, language)?;
    let program = self::lowering::lower(program, language)?;
    self::emitter::emit(program, source, language, options)
}
