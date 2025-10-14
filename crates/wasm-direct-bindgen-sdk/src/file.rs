use wasm_direct_utils::file::{is_dir, is_file};

use crate::bindings::core::filesystem::Metadata;

impl Metadata {
    #[inline]
    pub const fn is_dir(&self) -> bool {
        is_dir(self.mode)
    }

    #[inline]
    pub const fn is_file(&self) -> bool {
        is_file(self.mode)
    }
}
