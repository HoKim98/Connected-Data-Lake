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
//! record as a weak function with the same attributes. An operation over each
//! lane of whole vectors of 128 bits reads as one call per vector of the
//! record of its function of the vector set, which takes the lanes of each
//! vector and answers the lanes of one, its body reading the lanes.
//!
//! As a target it writes PolyASM IR as LLVM IR in the same spelling, runs the
//! machine-neutral pipeline of LLVM over it with zero target machine, reads
//! the answer back, and hands the program to the backend, whose machines are
//! the target. For a machine of `Architecture::Host` it writes the native
//! spelling instead, runs the pipeline and the code generation of LLVM for the
//! processor running the process, and hands the object to that machine; once
//! the machine loads it, the backend compiles the program as it stands. The
//! native spelling writes each record of the memory and the vector extension
//! sets the machine accelerates as vector code that joins its callers, the
//! binary32 exponential of the math set as code over binary64 values, and
//! each saturating truncation as the conversion and its selections. LLVM
//! lives in this crate alone.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod read;
mod write;

use ::alloc::{vec, vec::Vec};
use ::core::{cmp::Reverse, num::NonZero, ptr::null_mut};
use ::inkwell::{
    OptimizationLevel,
    context::Context,
    memory_buffer::MemoryBuffer,
    module::Module,
    passes::PassBuilderOptions,
    targets::{CodeModel, FileType, RelocMode, Target, TargetMachine},
};
use ::llvm_sys::{
    error::LLVMConsumeError, transforms::pass_builder::LLVMRunPasses,
};
use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    frontend::Frontend,
    ir::{Architecture, Instruction, Program, Register, Type},
    machine::Machine,
};
use ::std::thread::{available_parallelism, scope};
use ::wasm_direct_core::error::{bail, error};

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

    /// Carries the program to native code where the first machine of
    /// `Architecture::Host` loads it, and elsewhere through the pipeline of
    /// LLVM, keeping its records, imports, globals and data in place, and
    /// compiles the answer.
    fn target<B: Backend + ?Sized>(
        &self,
        backend: &B,
        compile: Compile<'_, '_>,
    ) -> Result<B::Artifact> {
        let program = compile.program;
        let host = |each: &&mut &mut dyn Machine| {
            each.capabilities().architecture == Architecture::Host
        };
        if let Some(machine) = compile.machines.iter_mut().find(host) {
            let extensions = program.records.iter().map(|each| {
                each.extension
                    .as_ref()
                    .is_some_and(|it| machine.accelerates(it))
            });
            let extensions = extensions.collect::<Vec<_>>();
            let objects =
                self::native(program, (&extensions, machine.guards()));
            let loaded = |objects: Vec<_>| machine.load(program, &objects);
            if objects.and_then(loaded).unwrap_or(false) {
                return backend.compile(compile);
            }
        }
        let context = Context::create();
        let text = write::write(compile.program, None)?;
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

/// Answers the objects the code generation of LLVM writes for the processor
/// running the process from the native spelling of `program`, where
/// `extensions` holds whether the machine accelerates the extension function
/// of each record: one object for each part of the records, the parts of
/// alike counts of instructions, each compiled on a thread of its own.
fn native(program: &Program, machine: (&[bool], u64)) -> Result<Vec<Vec<u8>>> {
    cfg_select! {
        feature = "hosted" => {}
        _ => {
            let config = ::inkwell::targets::InitializationConfig::default();
            if let Err(message) = Target::initialize_native(&config) {
                bail!(Unsupported, "LLVM holds zero native target: {message}")
            }
        }
    }
    let threads = available_parallelism().map_or(1, NonZero::get);
    let mut parts = vec![(0, vec![false; program.records.len()]); threads];
    let mut sizes: Vec<_> = (0..).zip(&program.records).collect();
    sizes.sort_by_key(|(_, each)| Reverse(each.body.len()));
    for (k, each) in sizes {
        let lightest = parts.iter_mut().min_by_key(|(load, _)| *load);
        if let Some((load, defines)) = lightest {
            (*load, defines[k]) = (*load + each.body.len() + 1, true);
        }
    }
    parts.retain(|(load, _)| *load > 0);
    scope(|scope| {
        let threads: Vec<_> = (parts.iter())
            .map(|(_, defines)| {
                scope.spawn(|| self::object(program, machine, defines))
            })
            .collect();
        let objects = threads.into_iter().map(|each| each.join());
        let objects = objects.map(|each| {
            each.unwrap_or_else(|_| {
                bail!(Interrupted, "a thread of the code generation stops")
            })
        });
        objects.collect()
    })
}

/// Answers the object of the records `defines` names, the code generation of
/// LLVM writing it for the processor running the process.
fn object(
    program: &Program,
    (extensions, guards): (&[bool], u64),
    defines: &[bool],
) -> Result<Vec<u8>> {
    let context = Context::create();
    let spelling = |once| write::Spelling {
        extensions,
        defines,
        once,
        guards,
    };
    let text = write::write(program, Some(spelling(true)))?;
    let module = match self::module(&context, text.as_bytes()) {
        Ok(module) if module.verify().is_ok() => module,
        _ => {
            let text = write::write(program, Some(spelling(false)))?;
            self::module(&context, text.as_bytes())?
        }
    };
    let triple = TargetMachine::get_default_triple();
    let target = Target::from_triple(&triple);
    let target = target.map_err(|message| error!(Unsupported, "{message}"))?;
    let cpu = TargetMachine::get_host_cpu_name();
    let features = TargetMachine::get_host_cpu_features();
    let (cpu, features) = (cpu.to_string_lossy(), features.to_string_lossy());
    let (level, model) = (OptimizationLevel::Aggressive, CodeModel::Default);
    let Some(machine) = target.create_target_machine(
        &triple,
        &cpu,
        &features,
        level,
        RelocMode::PIC,
        model,
    ) else {
        bail!(Unsupported, "LLVM builds zero machines for the processor")
    };
    module.set_triple(&triple);
    module.set_data_layout(&machine.get_target_data().get_data_layout());
    let pipeline = PIPELINE.to_string_lossy();
    let options = PassBuilderOptions::create();
    if let Err(message) = module.run_passes(&pipeline, &machine, options) {
        bail!(InvalidData, "LLVM stops its pipeline: {message}")
    }
    match machine.write_to_memory_buffer(&module, FileType::Object) {
        Ok(object) => Ok(object.as_slice().to_vec()),
        Err(message) => {
            bail!(InvalidData, "LLVM writes zero objects: {message}")
        }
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
