use core::ffi::c_char;

use crate::{
    edma::result::IntoReturn, fs::DirEntry, result::Result, runtime::WorkId,
};

impl crate::builtins::fs_stream::FilesystemStreamModule
    for super::LocalIoUring
{
    #[inline]
    unsafe fn __listdir_raw(
        &self,
        ret: &'static IntoReturn<Result<DirEntry>>,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> WorkId {
        crate::edma::blocking::fs_stream::listdir_raw(ret, path_ptr, path_len)
    }
}
