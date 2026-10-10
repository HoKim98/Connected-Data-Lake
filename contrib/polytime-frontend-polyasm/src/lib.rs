//! PolyASM frontend: `source -> PolyASM IR -> target`, both directions over
//! PolyASM bytecode, under one Frontend impl.
//!
//! It is reached through [`::polytime_core::frontend::Frontend`], the one
//! name a caller holds, and [`PolyasmFrontend`] is the item it exposes:
//! every setting is a field of that struct, built through its `clap` derive
//! or through [`Default`]. `polytime` names [`PolyasmFrontend::new`] and
//! [`PolyasmFrontendOptions`] where it composes the frontend with a heap
//! ceiling, and both stand for that composition.
//!
//! As a source it reads PolyASM bytecode into PolyASM IR. The source a
//! caller hands it is a finished `.poly` container, so the translation is the
//! loader's own reading: [`::polytime_core::ir::Image`] links and decodes the
//! container once, and the answer is that image, the bytes for the identity
//! path and the linked, decoded program for every other stage.
//!
//! As a target it carries PolyASM IR on into the PolyASM bytecode the target
//! reads. The `--polyasm-target-width` setting names the pointer width of
//! the target: a width-unfixed container carries one port per width, the
//! answer is the image of that width's bytecode, and a fixed-width container
//! answers itself. The form the bytecode takes is the backend's, and the
//! machine a runtime composes this frontend with is the target itself.
//!
//! Errors are `wasm_direct_core`'s, and every figure the reading takes from
//! its caller is a field of the frontend. Anything said is said through
//! `::wasm_direct_core::tracing`, which the `tracing` features of
//! `wasm-direct-core` turn on.

#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod global;
mod options;

use ::alloc::vec::Vec;
use ::polytime_core::{
    Result,
    frontend::Frontend,
    ir::{Image, LinkedBytes},
};
use ::wasm_direct_core::error::bail;

pub use self::options::PolyasmFrontendOptions;
use self::options::TargetOptions;
use crate::consts::LANGUAGE;

/// The PolyASM implementation of the source-to-target boundary.
///
/// Every field is a setting, read through the `clap` derive (each with a long
/// flag, an environment variable and a default) or through [`Default`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ::clap::Parser)]
#[command(name = "polytime-frontend-polyasm")]
pub struct PolyasmFrontend {
    /// How a container is read into PolyASM IR.
    #[command(flatten)]
    options: PolyasmFrontendOptions,

    /// How PolyASM IR is carried on into the target's bytecode.
    #[command(flatten)]
    target: TargetOptions,
}

impl PolyasmFrontend {
    /// Opens a frontend that reads under the given options and carries the
    /// bytecode at the width it is read at.
    #[inline]
    pub const fn new(options: PolyasmFrontendOptions) -> Self {
        Self {
            options,
            target: TargetOptions { width: None },
        }
    }
}

impl Frontend for PolyasmFrontend {
    /// The container the source is, read as a program.
    type Output = Image;

    /// Names the language this frontend accepts.
    #[inline]
    fn language(&self) -> Option<&str> {
        Some(LANGUAGE)
    }

    /// Reads one container into the program it spells, carried at the width
    /// the target reads.
    ///
    /// The port is `polyasm-format`'s, and the link and the decode are the
    /// loader's own, so the answer is what the runtime reads, and the heap
    /// boundary records are placed against the extent
    /// [`PolyasmFrontendOptions::heap_end`] states.
    #[::wasm_direct_core::tracing::instrument(
        name = "polyasm_translate",
        level = Level::INFO,
        err(Display),
    )]
    #[inline]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        let bytes = match self.target.width {
            None => source,
            Some(width) => match ::polyasm_format::port::port(source, width) {
                Ok(ported) => ported,
                Err(error) => bail!(
                    InvalidData,
                    "porting the image to a {}-bit target answered {error}",
                    u8::from(width)
                ),
            },
        };
        Image::try_linked(LinkedBytes {
            bytes: Vec::from(bytes),
            heap_end: self.options.heap_end,
        })
    }
}
