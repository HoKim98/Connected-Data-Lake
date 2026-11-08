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
//! PolyASM IR beyond the LLVM intrinsics, the ordinals of their operations and
//! types leading their registers.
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

use self::consts::{BINARY, PIPELINE, TYPES, UNARY};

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

/// One complex row as a call: the name of its call, the ordinals of its
/// operations and types, its registers, and the register its answer lands in.
type Row = (&'static str, Vec<usize>, Vec<Register>, Option<Register>);

complex! {
    encode, decode, ordinals;
    MemorySize "memory_size" [] [] => to;
    MemoryGrow "memory_grow" [] [pages] => to;
    Map "map" [op: UNARY, element: TYPES] [to, from, count];
    Zip "zip" [op: BINARY, element: TYPES] [to, a, b, count];
    Reduce "reduce" [op: BINARY] [to, from, count] -> to;
    Dot "dot" [] [to, a, b, count] -> to;
    Axpy "axpy" [] [alpha, x, y, count];
    Softmax "softmax" [element: TYPES] [to, from, count];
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

/// Answers the register the answer of a call lands in.
fn answer(answer: Option<Register>) -> Result<Register> {
    match answer {
        Some(answer) => Ok(answer),
        None => bail!(InvalidData, "a row answers into zero registers"),
    }
}

/// Answers the move of `from` into `to`.
const fn copy(to: Register, from: Register) -> Instruction {
    Instruction::Move { to, from }
}

/// Writes the functions named first, which spell the call form of each
/// complex row but `Gemm`, from one row each: the variant, the name of its
/// call, its fields of operations and types with their tables, its register
/// fields in the order of the call, and the field its answer lands in, read and
/// written after `->` and written alone after `=>`.
macro complex($encode:ident, $decode:ident, $ordinals:ident; $(
    $variant:ident $name:literal [$($s:ident: $table:ident),*]
    [$($r:ident),*] $(-> $both:ident)? $(=> $out:ident)?;
)*) {
    /// Answers the call form of one complex row other than `Gemm`.
    fn $encode(row: &Instruction) -> Option<Row> {
        match *row {
            $(Instruction::$variant { $($s,)* $($r,)* $($out,)? } => {
                let ordinals = vec![$(self::ordinal(&$table, $s)),*];
                let answer = [$(Some($both),)? $(Some($out),)? None][0];
                Some(($name, ordinals, vec![$($r),*], answer))
            })*
            _ => None,
        }
    }

    /// Answers the count of the ordinals the call of `name` leads with.
    fn $ordinals(name: &str) -> usize {
        match name {
            $($name => <[&str]>::len(&[$(stringify!($s)),*]),)*
            _ => 0,
        }
    }

    /// Answers the complex row the call of `name` over `ordinals` and
    /// `registers` stands for, its answer landing in `answer`, after the
    /// move of the field it reads and writes.
    fn $decode(
        name: &str,
        ordinals: &[usize],
        registers: &[Register],
        answer: Option<Register>,
    ) -> Result<Vec<Instruction>> {
        let mut rows = Vec::new();
        match (name, ordinals, registers) {
            $(($name, &[$($s),*], &[$($r),*]) => {
                $(let $s = self::pick(&$table, $s)?;)*
                $(let $out = self::answer(answer)?;)?
                $(
                    rows.push(self::copy(self::answer(answer)?, $both));
                    let $both = self::answer(answer)?;
                )?
                rows.push(Instruction::$variant { $($s,)* $($r,)* $($out)? });
            })*
            _ => bail!(Unsupported, "the row {name} lies outside PolyASM IR"),
        }
        Ok(rows)
    }
}
