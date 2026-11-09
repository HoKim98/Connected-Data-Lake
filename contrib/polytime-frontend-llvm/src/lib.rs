//! The LLVM frontend, whose source is LLVM IR and whose target LLVM carries.
//!
//! As a source it reads one LLVM module, in text or in bitcode, into PolyASM
//! IR. Each function the module defines becomes a record in module order, and
//! the function named `main` the entry. Each function it declares becomes an
//! import, each global of address space 1 a global of PolyASM IR, and every
//! other global a datum of linear memory from address 1024 on, followed by
//! the stack its frames take. Integers narrower than their register hold zero
//! upper bits, integers wider than 64 bits span 64-bit words from the low one
//! on, as the code generation of WebAssembly breaks them down, a vector holds
//! one register per element, the address of a function is its ordinal plus
//! one, and calls of declarations named `polyasm.<row>` spell the rows of
//! PolyASM IR beyond the LLVM intrinsics. An intrinsic beyond the instructions
//! of WebAssembly reads as the call of its function of the C library, as
//! WebAssembly calls it. A function whose attributes `polyasm-namespace` and
//! `polyasm-name` name an extension function becomes the record of that
//! function, its body the fallback, and the target direction writes such a
//! record as a weak function with the same attributes.
//!
//! As a target it writes PolyASM IR as LLVM IR in the same spelling, runs the
//! machine-neutral pipeline of LLVM over it with zero target machine, reads
//! the answer back, and hands the program to the backend, whose machines are
//! the target. LLVM lives in this crate alone.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

mod consts;
mod read;
mod write;

use ::alloc::{vec, vec::Vec};
use ::core::ptr::null_mut;
use ::inkwell::{
    context::Context, memory_buffer::MemoryBuffer, module::Module,
    passes::PassBuilderOptions,
};
use ::llvm_sys::{
    error::LLVMConsumeError, transforms::pass_builder::LLVMRunPasses,
};
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    frontend::Frontend,
    ir::{Instruction, Program, Register, Type},
};
use ::wasm_direct_core::error::bail;

use self::consts::PIPELINE;

/// The Frontend of LLVM IR.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LlvmFrontend;

impl Frontend for LlvmFrontend {
    fn language(&self) -> &str {
        "llvm"
    }

    fn translate(&self, source: &[u8]) -> Result<Program> {
        let context = Context::create();
        let module = self::module(&context, source)?;
        read::read(module.as_mut_ptr(), Program::default())
    }

    /// Carries the program through the pipeline of LLVM, keeping its records,
    /// imports, globals and data in place, and compiles the answer.
    fn target<B: Backend + ?Sized>(
        &self,
        backend: &B,
        compile: Compile<'_, '_>,
    ) -> Result<B::Artifact> {
        let context = Context::create();
        let text = write::write(compile.program)?;
        let module = self::module(&context, text.as_bytes())?;
        let options = PassBuilderOptions::create();
        let (pipeline, options) = (PIPELINE.as_ptr(), options.as_mut_ptr());
        // SAFETY: the module and the options live across the call, and LLVM
        // takes zero target machine as the machine-neutral pipeline.
        let error = unsafe {
            LLVMRunPasses(module.as_mut_ptr(), pipeline, null_mut(), options)
        };
        if !error.is_null() {
            // SAFETY: the error stands unread, and the call releases it.
            unsafe { LLVMConsumeError(error) };
            bail!(InvalidData, "LLVM stops its pipeline over the program")
        }
        let mut program = compile.program.clone();
        (program.records, program.hints) = (Vec::new(), Vec::new());
        let mut program = read::read(module.as_mut_ptr(), program)?;
        let names = compile.program.records.iter().map(|each| &each.name);
        for (record, name) in program.records.iter_mut().zip(names) {
            record.name.clone_from(name);
        }
        let program = &program;
        backend.compile(Compile { program, ..compile })
    }
}

/// One row as a call: the name of its call, its registers, and the register
/// its answer lands in.
type Row = (&'static str, Vec<Register>, Register);

rows! {
    encode, decode;
    MemorySize "memory_size" [] => to;
    MemoryGrow "memory_grow" [pages] => to;
}

/// Parses `source`, text or bitcode, into a module of `context`.
fn module<'c>(context: &'c Context, source: &[u8]) -> Result<Module<'c>> {
    let buffer = MemoryBuffer::create_from_memory_range_copy(source, "source");
    match context.create_module_from_ir(buffer) {
        Ok(module) => Ok(module),
        Err(message) => bail!(InvalidData, "LLVM stops the source: {message}"),
    }
}

/// Answers the bits one value of `ty` spans.
fn width(ty: Type) -> u32 {
    8 * u32::from(ty.bytes().count())
}

/// Answers the ordinal of `item` in `table`.
fn ordinal<T: PartialEq>(table: &[T], item: T) -> usize {
    table.iter().position(|each| *each == item).unwrap_or(0)
}

/// Answers the item of `table` at `ordinal`.
fn pick<T: Copy>(table: &[T], ordinal: usize) -> Result<T> {
    match table.get(ordinal) {
        Some(&item) => Ok(item),
        None => bail!(InvalidData, "ordinal {ordinal} lies outside its table"),
    }
}

/// Writes the functions named first, which spell the call form of each row
/// of `polyasm.<row>` from one row each: the variant, the name of its call,
/// its register fields in the order of the call, and the field its answer
/// lands in.
macro rows($encode:ident, $decode:ident; $(
    $variant:ident $name:literal [$($r:ident),*] => $out:ident;
)*) {
    /// Answers the call form of one row of `polyasm.<row>`.
    fn $encode(row: &Instruction) -> Option<Row> {
        match *row {
            $(Instruction::$variant { $($r,)* $out } => {
                Some(($name, vec![$($r),*], $out))
            })*
            _ => None,
        }
    }

    /// Answers the row the call of `name` over `registers` stands for, its
    /// answer landing in `answer`.
    fn $decode(
        name: &str,
        registers: &[Register],
        answer: Option<Register>,
    ) -> Result<Instruction> {
        match (name, registers, answer) {
            $(($name, &[$($r),*], Some($out)) => {
                Ok(Instruction::$variant { $($r,)* $out })
            })*
            _ => bail!(Unsupported, "the row {name} lies outside PolyASM IR"),
        }
    }
}
