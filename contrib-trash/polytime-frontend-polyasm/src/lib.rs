//! PolyASM frontend: `source -> PolyASM IR -> target`, both directions over
//! PolyASM bytecode, under one Frontend impl.
//!
//! It is reached through [`::polytime_core::frontend::Frontend`], the one
//! name a caller holds, and [`PolyasmFrontend`] is the item it exposes:
//! every setting is a field of that struct, built through its `clap` derive
//! or through [`Default`]. `polytime` names the heap ceiling field where it
//! composes the frontend with a heap ceiling.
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

use ::alloc::vec::Vec;
use ::polyasm_format::syscall::PointerWidth;
use ::polytime_core::{
    Result,
    frontend::Frontend,
    ir::{Image, LinkedBytes},
};
use ::wasm_direct_core::error::bail;

use crate::consts::LANGUAGE;

/// The PolyASM implementation of the source-to-target boundary.
///
/// Every field is a setting, read through the `clap` derive (each with a long
/// flag, an environment variable and a default) or through [`Default`]. The
/// figure a `.poly` reading takes from its caller is the extent the heap
/// boundary records are placed against, and the figure the target direction
/// takes is the pointer width the target reads. A runner flattens the
/// frontend into its top-level command line, and its clap parse fills the
/// fields; a caller without one holds the defaults, the unstated extent and
/// the bytecode as it is read.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ::clap::Parser)]
#[command(name = "polytime-frontend-polyasm")]
pub struct PolyasmFrontend {
    /// The extent the heap boundary records are placed against.
    ///
    /// The caller states what it built the image against, the way a frontend
    /// that writes the container states the linear memory it asked for, and
    /// an image carrying a heap boundary record links only against a stated
    /// extent. `None` leaves the extent unstated, and an image free of
    /// boundary records links the same way under both answers.
    #[arg(long = "polyasm-heap-end", env = "POLYTIME_POLYASM_HEAP_END")]
    pub heap_end: Option<u64>,

    /// The pointer width the target reads, absent where the bytecode is
    /// carried at the width it is read at: the last arrow of
    /// `source -> PolyASM IR -> target`.
    ///
    /// A width-unfixed image carries one port per width, and the target
    /// direction answers the port of this width; a fixed-width image answers
    /// itself.
    #[arg(
        id = "polyasm-target-width",
        long = "polyasm-target-width",
        env = "POLYTIME_POLYASM_TARGET_WIDTH",
        value_enum
    )]
    pub width: Option<PointerWidth>,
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
    /// [`PolyasmFrontend::heap_end`] states.
    #[::wasm_direct_core::tracing::instrument(
        name = "polyasm_translate",
        level = Level::INFO,
        err(Display),
    )]
    #[inline]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        let bytes = match self.width {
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
            heap_end: self.heap_end,
        })
    }
}
