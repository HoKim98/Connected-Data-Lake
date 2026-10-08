//! The [`Frontend`] the interchange language is translated through.

use ::polyasm_format::syscall::PointerWidth;
use ::polytime_core::{
    Result,
    frontend::Frontend,
    ir::{Image, LinkedBytes},
};
use ::wasm_direct_core::error::bail;

use ::polyasm::object::Object;

pub use crate::consts::interchange::LANGUAGE;
use crate::interchange::link::{Linking, Product, link};

/// What one interchange translation links.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InterchangeOptions {
    /// The extent the heap boundary records are placed against, and nothing
    /// where the loader states it.
    pub heap_end: Option<u64>,
    /// What the link publishes.
    pub product: Product,
    /// The pointer width the objects were compiled at.
    pub width: PointerWidth,
}

/// A frontend that links the compiler's relocatable objects into one PolyASM
/// program.
///
/// Its source is a run of `POBJ` objects written back to back, the local
/// crate's first and every dependency's after it, which is exactly what the
/// compiler holds when it publishes an executable or a `cdylib`.
#[derive(Clone, Debug)]
pub struct InterchangeFrontend {
    options: InterchangeOptions,
}

impl InterchangeFrontend {
    /// Answers a frontend that links under the given options.
    #[inline]
    pub const fn new(options: InterchangeOptions) -> Self {
        Self { options }
    }

    /// Answers the options this frontend links under.
    #[inline]
    pub const fn options(&self) -> &InterchangeOptions {
        &self.options
    }
}

impl Frontend for InterchangeFrontend {
    /// The linked container, read as a program.
    ///
    /// The type is `polytime-core`'s, the one every frontend ending in a
    /// container answers, so one reading of the container format serves them
    /// all.
    type Output = Image;

    #[inline]
    fn language(&self) -> Option<&str> {
        Some(LANGUAGE)
    }

    /// Links one run of objects into the program it spells.
    ///
    /// # Errors
    ///
    /// Answers `Err` where an object is malformed, the link stops, or the
    /// linked container does not read back.
    #[::wasm_direct_core::tracing::instrument(
        name = "interchange_translate",
        level = Level::INFO,
        skip(self, source),
        err(Display),
    )]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        let objects = match Object::decode_run(source) {
            Err(error) => bail!(InvalidData, "{error}"),
            Ok(objects) => objects,
        };
        let bytes = match link(Linking {
            objects,
            product: self.options.product,
            width: self.options.width,
        }) {
            Err(error) => bail!(InvalidData, "{error}"),
            Ok(bytes) => bytes,
        };
        Image::try_linked(LinkedBytes {
            bytes,
            heap_end: self.options.heap_end,
        })
    }
}
