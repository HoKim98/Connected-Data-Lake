use core::ffi::c_char;

use crate::{fs::DirEntry, result::Result};

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait FilesystemStream {
    /// # Safety
    ///
    /// The pointer's position, alignment, and size must be valid. Otherwise, it
    /// will be trapped in an isolated environment. In a non-isolated
    /// environment, unexpected behavior will occur.
    async unsafe fn listdir_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<DirEntry>;
}

#[cfg(feature = "alloc")]
#[inline]
pub async fn listdir(
    path: &crate::path::Path,
) -> Result<crate::edma::stream::WorkStream<DirEntry>> {
    use crate::primitive::U64Primitive;

    // CString
    let path_ptr = path.as_ptr();
    let path_len = path.len_with_nul().to_u64();

    // Call
    let mut ret = crate::edma::stream::StreamReturn::<DirEntry>::uninit();
    let id = unsafe { self::__listdir_raw(ret.as_ptr(), path_ptr, path_len) };

    // Detect if the work is completed.
    if id.is_nil() {
        // SAFETY: The work is completed.
        return unsafe { ret.assume_init_error() };
    }

    // Cast
    Ok(crate::edma::stream::WorkStream::new(id, ret))
}
