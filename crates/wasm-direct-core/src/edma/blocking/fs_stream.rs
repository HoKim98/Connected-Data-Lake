use core::{
    ffi::c_char,
    pin::Pin,
    task::{Context, Poll},
};

use crate::{
    edma::result::IntoReturn,
    error::Error,
    fs::DirEntry,
    result::Result,
    runtime::{WorkHandle, WorkId},
};

impl crate::builtins::fs_stream::FilesystemStreamModule for super::Blocking {
    #[inline]
    unsafe fn __listdir_raw(
        &self,
        ret: &'static IntoReturn<Result<DirEntry>>,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> crate::runtime::WorkId {
        self::listdir_raw(ret, path_ptr, path_len)
    }
}

pub(crate) fn listdir_raw(
    ret: &'static IntoReturn<Result<DirEntry>>,
    path_ptr: *const c_char,
    path_len: u64,
) -> WorkId {
    // Validate path
    let path = match super::fs::validate_path(path_ptr, path_len) {
        Ok(path) => path,
        Err(error) => {
            ret.write(Err(error));
            return WorkId::NIL;
        }
    };

    // Open
    let dirname = path.as_ptr();
    let dirp = unsafe {
        // SAFETY: Valid parameters
        ::libc::opendir(dirname)
    };

    // Do nothing if failed to open.
    if dirp.is_null() {
        ret.write(Err(Error::last_os_error()));
        return WorkId::NIL;
    }

    struct Listdir {
        dirp: *mut ::libc::DIR,
        ret: &'static IntoReturn<Result<DirEntry>>,
        work_id: WorkId,
    }

    impl Unpin for Listdir {}

    impl Future for Listdir {
        type Output = ();

        fn poll(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            // Do nothing if the data is not taken yet.
            if self.ret.is_ready() {
                return Poll::Pending;
            }

            // Poll next
            let entry_ptr = unsafe {
                // SAFETY: Valid parameters
                let errno = cfg_select! {
                    target_os = "macos" => ::libc::__error(),
                    _ => ::libc::__errno_location(),
                };
                *errno = 0; // clear
                ::libc::readdir(self.dirp)
            };

            // Branch if empty
            if entry_ptr.is_null() {
                // SAFETY: Always safe
                let errno = cfg_select! {
                    target_os = "macos" => unsafe { *::libc::__error() },
                    _ => unsafe { *::libc::__errno_location() },
                };
                if errno == 0 {
                    // Success -> EOS
                    self.ret.close()
                } else {
                    // Error
                    let error = Error::last_os_error();
                    self.ret.write(Err(error))
                }
                self.work_id.wake();
                return Poll::Ready(());
            }

            // Store
            let entry = unsafe { entry_ptr.as_ref_unchecked().into() };
            self.ret.write(Ok(entry));
            self.work_id.wake();
            Poll::Pending
        }
    }

    impl WorkHandle for Listdir {}

    impl Drop for Listdir {
        #[inline]
        fn drop(&mut self) {
            // Close, ignoring the errors.
            // SAFETY: The pointer must be alive.
            unsafe { ::libc::closedir(self.dirp) };
        }
    }

    let work_id = WorkId::current();
    let future = Listdir { dirp, ret, work_id };
    crate::runtime::spawn_local_work(future)
}
