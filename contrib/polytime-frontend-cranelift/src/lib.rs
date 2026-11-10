//! The Cranelift frontend, whose source is Cranelift IR and whose target
//! Cranelift carries.
//!
//! As a source it reads one unit of Cranelift IR, in its text form, into
//! PolyASM IR. Each function of the unit becomes a record in unit order, and
//! the function named `%main` the entry. A call of a function the unit
//! defines, or of the user name `u0:<k>`, calls the record of ordinal `k`; a
//! call of the user name `u1:<k>` calls the import of ordinal `k` of the
//! program the unit extends; a call of any other name calls the import of
//! that name, added on its first call. Integers narrower than 32 bits hold
//! zero upper bits in their register, the address of a function is its
//! ordinal plus one, and the stack slots of each function take their bytes
//! below a stack pointer global, over a stack of 1 MiB from address 1024 on.
//! The library calls `%Memcpy`, `%Memmove` and `%Memset` spell the bulk rows,
//! and the calls of `%polyasm_<row>` spell the globals and the size and the
//! growth of linear memory, the ordinals of their globals closing the name,
//! each after an underscore. Cranelift IR carries zero identities of
//! extension functions: the target direction keeps the identity of each
//! record beside its name.
//!
//! As a target it writes PolyASM IR as Cranelift IR in the same spelling,
//! runs the machine-neutral mid-end of Cranelift over it under its flags with
//! zero instruction set, reads the answer back, and hands the program to the
//! backend, whose machines are the target. Cranelift lives in this crate
//! alone.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

mod consts;
mod read;
mod write;

use ::alloc::{vec, vec::Vec};
use ::core::str;

use ::cranelift_codegen::{
    CodegenResult, Context,
    control::ControlPlane,
    settings::{self, Flags},
};
use ::cranelift_reader::parse_functions;
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    frontend::Frontend,
    ir::{Instruction, Program, Register},
};
use ::wasm_direct_core::error::bail;

/// The Frontend of Cranelift IR.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CraneliftFrontend;

impl Frontend for CraneliftFrontend {
    fn language(&self) -> &str {
        "cranelift"
    }

    fn translate(&self, source: &[u8]) -> Result<Program> {
        let Ok(text) = str::from_utf8(source) else {
            bail!(InvalidData, "the source holds bytes outside UTF-8")
        };
        match parse_functions(text) {
            Ok(functions) => read::read(&functions, Program::default()),
            Err(error) => {
                bail!(InvalidData, "Cranelift stops the source: {error}")
            }
        }
    }

    /// Carries the program through the mid-end of Cranelift, keeping its
    /// records, imports, globals and data in place, and compiles the answer.
    fn target<B: Backend + ?Sized>(
        &self,
        backend: &B,
        compile: Compile<'_, '_>,
    ) -> Result<B::Artifact> {
        let flags = Flags::new(settings::builder());
        let mut functions = Vec::new();
        for function in write::write(compile.program)? {
            let mut context = Context::for_function(function);
            if let Err(error) = self::optimize(&mut context, &flags) {
                bail!(InvalidData, "Cranelift stops its mid-end: {error}")
            }
            functions.push(context.func);
        }
        let mut program = compile.program.clone();
        program.records.clear();
        let mut program = read::read(&functions, program)?;
        let sources = &compile.program.records;
        for (record, source) in program.records.iter_mut().zip(sources) {
            record.name.clone_from(&source.name);
            record.extension.clone_from(&source.extension);
        }
        let program = &program;
        backend.compile(Compile { program, ..compile })
    }
}

/// One row as a call: the name of its row, the ordinals of its globals, its
/// registers, and the register its answer lands in.
type Row = (&'static str, Vec<usize>, Vec<Register>, Option<Register>);

rows! {
    encode, decode;
    MemorySize "memory_size" [] => to;
    MemoryGrow "memory_grow" [pages] => to;
    MemoryCopy "memory_copy" [to, from, length];
    MemoryFill "memory_fill" [to, value, length];
}

/// Runs the machine-neutral mid-end of Cranelift over the function of
/// `context`: the passes of its optimizer under `flags`, with zero
/// instruction set.
fn optimize(context: &mut Context, flags: &Flags) -> CodegenResult<()> {
    context.compute_cfg();
    context.compute_domtree();
    context.eliminate_unreachable_code(flags)?;
    context.remove_constant_phis(flags)?;
    context.func.dfg.resolve_all_aliases();
    context.egraph_pass(flags, &mut ControlPlane::default())
}

/// Answers the register the answer of a call lands in.
fn answer(answer: Option<Register>) -> Result<Register> {
    match answer {
        Some(answer) => Ok(answer),
        None => bail!(InvalidData, "a row answers into zero registers"),
    }
}

/// Writes the functions named first, which spell the call form of each row
/// but `GlobalGet` and `GlobalSet`, from one row each: the variant, the name
/// of its row, its register fields in the order of the call, and the field
/// its answer lands in after `=>`.
macro rows($encode:ident, $decode:ident; $(
    $variant:ident $name:literal [$($r:ident),*] $(=> $out:ident)?;
)*) {
    /// Answers the call form of one row other than `GlobalGet` and
    /// `GlobalSet`.
    fn $encode(row: &Instruction) -> Option<Row> {
        match *row {
            $(Instruction::$variant { $($r,)* $($out,)? } => {
                let answer = [$(Some($out),)? None][0];
                Some(($name, Vec::new(), vec![$($r),*], answer))
            })*
            _ => None,
        }
    }

    /// Answers the row the call of `name` over `ordinals` and `registers`
    /// stands for, its answer landing in `answer`.
    fn $decode(
        name: &str,
        ordinals: &[usize],
        registers: &[Register],
        answer: Option<Register>,
    ) -> Result<Instruction> {
        match (name, ordinals, registers) {
            $(($name, [], &[$($r),*]) => {
                $(let $out = self::answer(answer)?;)?
                Ok(Instruction::$variant { $($r,)* $($out)? })
            })*
            _ => bail!(Unsupported, "the row {name} lies outside PolyASM IR"),
        }
    }
}
