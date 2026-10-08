//! PolyASM frontend: a finished `.poly` container read as the program it
//! spells.
//!
//! It is reached through [`::polytime_core::frontend::Frontend`], the one
//! name a caller holds. The source a caller hands it is PolyASM bytecode, so
//! the translation is the loader's own reading: [`::polytime_core::ir::Image`]
//! links and decodes the container once, and the answer is that image, the
//! bytes for the identity path and the linked, decoded program for every
//! other stage.
//!
//! This is the PolyASM frontend `polytime-machine-polyasm` pairs with its
//! identity machine: the frontend opens the container a PolyASM machine
//! writes, so the two sit at the two ends of one pipeline and meet directly.
//!
//! Errors are `wasm_direct_core`'s, and the one figure the reading takes from
//! its caller is a flag on [`PolyasmFrontendOptions`]. Anything said is said
//! through `::wasm_direct_core::tracing`, behind the `tracing` and
//! `tracing-debug` features.

#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod global;
pub mod options;

use ::alloc::vec::Vec;
use ::polytime_core::ir::{Image, LinkedBytes};
pub use ::polytime_core::{Result, frontend::Frontend};

pub use self::options::PolyasmFrontendOptions;
use crate::consts::LANGUAGE;

/// The PolyASM implementation of the source-to-PolyASM boundary.
#[derive(Copy, Clone, Debug, Default)]
pub struct PolyasmFrontend {
    options: PolyasmFrontendOptions,
}

impl PolyasmFrontend {
    /// Opens a frontend that reads under the given options.
    #[inline]
    pub const fn new(options: PolyasmFrontendOptions) -> Self {
        Self { options }
    }

    /// Answers the options this frontend reads under.
    #[inline]
    pub const fn options(&self) -> &PolyasmFrontendOptions {
        &self.options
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

    /// Reads one container into the program it spells.
    ///
    /// The link and the decode are the loader's own, so the answer is what
    /// the runtime reads, and the heap boundary records are placed against
    /// the extent [`PolyasmFrontendOptions::heap_end`] states.
    #[::wasm_direct_core::tracing::instrument(
        name = "polyasm_translate",
        level = Level::INFO,
        err(Display),
    )]
    #[inline]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        Image::try_linked(LinkedBytes {
            bytes: Vec::from(source),
            heap_end: self.options.heap_end,
        })
    }
}
