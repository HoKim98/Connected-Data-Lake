//! The modules of a crate graph, linked into the one module the frontend
//! lowers.
//!
//! A compiler backend hands [`crate::LlvmFrontend`] the first module of a
//! crate graph as the source and names every other module in the
//! `--llvm-link` setting. Every step between those modules and the one module
//! the lowering reads lives here: the modules are read, parsed and linked into
//! the source in the order they are named. The frontend shares the LLVM of the
//! process that loads it, so it reads the bitcode that LLVM writes.

use ::std::{
    fs,
    path::{Path, PathBuf},
};

use ::inkwell::{
    context::Context, memory_buffer::MemoryBuffer, module::Module,
};
use ::wasm_direct_core::error::bail;

use crate::Result;

/// Links every named module into the source module and answers its bytes.
///
/// # Errors
///
/// Answers `Err` where a module reads or links with a stop.
#[::wasm_direct_core::tracing::instrument(
    name = "llvm_merge",
    level = Level::INFO,
    skip_all,
    err(Display),
)]
pub(crate) fn merged(source: &[u8], link: &[PathBuf]) -> Result<Vec<u8>> {
    let context = Context::create();
    let joined = parsed(&context, source, Path::new(env!("CARGO_PKG_NAME")))?;
    for path in link {
        let next = parsed(&context, &read(path)?, path)?;
        if let Err(error) = joined.link_in_module(next) {
            bail!(InvalidData, "{} links with {error}", path.display());
        }
    }
    Ok(joined.write_bitcode_to_memory().as_slice().to_vec())
}

/// Reads one named file whole.
fn read(path: &Path) -> Result<Vec<u8>> {
    match fs::read(path) {
        Err(error) => bail!(NotFound, "{} reads with {error}", path.display()),
        Ok(bytes) => Ok(bytes),
    }
}

/// Reads one module, whichever of the two spellings it arrived in.
fn parsed<'ctx>(
    context: &'ctx Context,
    bytes: &[u8],
    path: &Path,
) -> Result<Module<'ctx>> {
    let buffer = MemoryBuffer::create_from_memory_range_copy(
        bytes,
        env!("CARGO_PKG_NAME"),
    );
    match context.create_module_from_ir(buffer) {
        Err(error) => {
            bail!(
                InvalidData,
                "{} reads as a module with {error}",
                path.display()
            )
        }
        Ok(module) => Ok(module),
    }
}
