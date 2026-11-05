//! The interchange half of the [`Frontend`] of [`CraneliftFrontend`]: a run
//! of the compiler's objects, linked into the container one program is.
//!
//! [`Frontend`]: ::polytime_core::frontend::Frontend

use ::alloc::vec::Vec;
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use ::polyasm::object::Object;

use crate::{
    CraneliftFrontend,
    interchange::link::{Linking, Product, link},
};

impl CraneliftFrontend {
    /// Links one run of objects into the container they spell.
    ///
    /// # Errors
    ///
    /// Answers `Err` where an object is malformed or the link stops.
    #[::wasm_direct_core::tracing::instrument(
        name = "interchange_translate",
        level = Level::INFO,
        skip(self, source),
        err(Display),
    )]
    pub(crate) fn linked(&self, source: &[u8]) -> Result<Vec<u8>> {
        let objects = match Object::decode_run(source) {
            Err(error) => bail!(InvalidData, "{error}"),
            Ok(objects) => objects,
        };
        let product = match self.library {
            true => Product::Cdylib,
            false => Product::Executable,
        };
        match link(Linking {
            objects,
            product,
            width: self.width,
        }) {
            Err(error) => bail!(InvalidData, "{error}"),
            Ok(bytes) => Ok(bytes),
        }
    }
}
