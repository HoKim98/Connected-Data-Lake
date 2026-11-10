//! The C frontend, whose source is C or C++ and whose target is C code.
//!
//! As a source it reads one unit of C or C++ into PolyASM IR: Clang writes the
//! LLVM bitcode of the unit, and the LLVM frontend reads that bitcode, so each
//! function the unit defines becomes a record, the function `main` the entry,
//! and each call of a declaration whose assembly label reads `polyasm.<row>` a
//! row of PolyASM IR.
//!
//! As a target it writes PolyASM IR as one unit of C: the record of ordinal
//! `k` as the function `r<k>`, the import of ordinal `k` as the declaration
//! `h<k>`, the global of ordinal `k` as `g<k>` of address space 1, each
//! register as a local of its type, each access of linear memory through the
//! address its register holds, and the record of an extension function as a
//! weak function. The frontend keeps that C code, reads it back through
//! Clang, keeps the identity of each extension function beside the name of
//! its record, and hands the program to the backend, whose machines are the
//! target.

mod consts;
mod write;

use ::std::{
    cell::RefCell,
    io::Write,
    process::{Command, Stdio},
};

use ::polytime_core::{
    Result,
    backend::{Backend, Compile},
    frontend::Frontend,
    ir::{Instruction, Program},
};
use ::polytime_frontend_llvm::LlvmFrontend;
use ::wasm_direct_core::error::bail;

use self::consts::{CLANG, FLAGS};

/// The Frontend of C and C++; `String::from(&frontend)` answers the C code
/// its target direction writes last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CFrontend {
    /// The language Clang reads each source as: `c` or `c++`.
    language: String,
    /// The C code the target direction writes last.
    code: RefCell<String>,
}

impl Default for CFrontend {
    fn default() -> Self {
        Self::from("c")
    }
}

/// Reads each source as the language `language` names.
impl From<&str> for CFrontend {
    fn from(language: &str) -> Self {
        let (language, code) = (language.into(), RefCell::default());
        Self { language, code }
    }
}

/// Answers the C code the target direction of `frontend` writes last.
impl From<&CFrontend> for String {
    fn from(frontend: &CFrontend) -> Self {
        frontend.code.borrow().clone()
    }
}

impl Frontend for CFrontend {
    fn language(&self) -> &str {
        &self.language
    }

    fn translate(&self, source: &[u8]) -> Result<Program> {
        self::read(&self.language, source)
    }

    /// Writes the program as C code, keeps the code, reads it back through
    /// Clang with the names, entry, imports, globals and data in place, and
    /// compiles the answer.
    fn target<B: Backend + ?Sized>(
        &self,
        backend: &B,
        compile: Compile<'_, '_>,
    ) -> Result<B::Artifact> {
        let code = write::write(compile.program)?;
        let read = self::read("c", code.as_bytes());
        *self.code.borrow_mut() = code;
        let program = &self::restore(compile.program, read?)?;
        backend.compile(Compile { program, ..compile })
    }
}

/// Reads one unit of `language` into PolyASM IR: Clang writes its LLVM
/// bitcode, and the LLVM frontend reads the bitcode. The status of Clang
/// decides first, because Clang closes its input early only as it stops.
fn read(language: &str, source: &[u8]) -> Result<Program> {
    let child = Command::new(CLANG)
        .args(["-x", language])
        .args(FLAGS.split(' '))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let output = child.and_then(|mut child| {
        let pipe = child.stdin.take();
        let written = pipe.map_or(Ok(()), |mut pipe| pipe.write_all(source));
        Ok((child.wait_with_output()?, written))
    });
    match output {
        Ok((output, _)) if !output.status.success() => {
            let message = String::from_utf8_lossy(&output.stderr);
            let message = message.trim_end();
            bail!(InvalidData, "Clang stops the source: {message}")
        }
        Ok((output, Ok(()))) => LlvmFrontend.translate(&output.stdout),
        Ok((_, Err(error))) | Err(error) => {
            bail!(Unsupported, "Clang stops before the source: {error}")
        }
    }
}

/// Answers `read`, the program the C code of `program` reads back into, with
/// its records in the order of their ordinals, each call naming the record or
/// the import of `program` it calls, and the names, entry, imports, globals,
/// pages and data of `program`.
fn restore(program: &Program, read: Program) -> Result<Program> {
    let records = self::ordinals(read.records.iter().map(|each| &each.name))?;
    let imports = self::ordinals(read.imports.iter().map(|each| &each.name))?;
    let mut order: Vec<_> = records.iter().copied().zip(read.records).collect();
    order.sort_by_key(|&(k, _)| k);
    let mut answer = program.clone();
    for ((_, mut record), each) in order.into_iter().zip(&mut answer.records) {
        for instruction in &mut record.body {
            match instruction {
                Instruction::Call { record, .. } => {
                    *record = self::pick(&records, *record)?;
                }
                Instruction::Host { import, .. } => {
                    *import = self::pick(&imports, *import)?;
                }
                _ => {}
            }
        }
        record.name.clone_from(&each.name);
        record.extension.clone_from(&each.extension);
        *each = record;
    }
    Ok(answer)
}

/// Answers the ordinal each name `r<k>` or `h<k>` of the C code closes with.
fn ordinals<'a>(names: impl Iterator<Item = &'a String>) -> Result<Vec<u32>> {
    let ordinal = |name: &String| match name.get(1..).map(str::parse) {
        Some(Ok(k)) => Ok(k),
        _ => bail!(InvalidData, "Clang answers the function {name}"),
    };
    names.map(ordinal).collect()
}

/// Answers the ordinal `ordinals` holds at `k`.
fn pick(ordinals: &[u32], k: u32) -> Result<u32> {
    match usize::try_from(k).ok().and_then(|k| ordinals.get(k)) {
        Some(&ordinal) => Ok(ordinal),
        None => bail!(InvalidData, "ordinal {k} lies outside the C code"),
    }
}
