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
    let mut modules = vec![(
        parsed(&context, source, Path::new(env!("CARGO_PKG_NAME")))?,
        PathBuf::from(env!("CARGO_PKG_NAME")),
    )];
    for path in link {
        modules.push((parsed(&context, &read(path)?, path)?, path.clone()));
    }

    // Each link walks the whole destination module, so the modules join
    // pairwise in rounds, each pair in its named order: every module takes
    // part in a logarithmic number of links, where joining them one after
    // another into one growing module takes a quadratic number of steps.
    while modules.len() > 1 {
        let mut joined = Vec::with_capacity(modules.len().div_ceil(2));
        let mut pairs = modules.into_iter();
        while let Some((left, name)) = pairs.next() {
            if let Some((right, path)) = pairs.next()
                && let Err(error) = left.link_in_module(right)
            {
                bail!(InvalidData, "{} links with {error}", path.display());
            }
            joined.push((left, name));
        }
        modules = joined;
    }
    let (joined, _) = modules.remove(0);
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
