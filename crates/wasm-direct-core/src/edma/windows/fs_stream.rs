use core::{
    ffi::c_char,
    mem,
    pin::Pin,
    task::{Context, Poll},
};

use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        FindClose, FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW,
    },
};

use crate::{
    edma::result::IntoReturn,
    fs::DirEntry,
    result::Result,
    runtime::{WorkHandle, WorkId},
};

impl crate::builtins::fs_stream::FilesystemStreamModule for super::LocalIocp {
    #[inline]
    unsafe fn __listdir_raw(
        &self,
        ret: &'static IntoReturn<Result<DirEntry>>,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> WorkId {
        self::listdir_raw(ret, path_ptr, path_len)
    }
}

pub(crate) fn listdir_raw(
    ret: &'static IntoReturn<Result<DirEntry>>,
    path_ptr: *const c_char,
    path_len: u64,
) -> WorkId {
    // Validate path
    let mut path = match super::fs::validate_path(path_ptr, path_len) {
        Ok(path) => path,
        Err(error) => {
            ret.write(Err(error));
            return WorkId::NIL;
        }
    };

    // Open
    path.pop();
    path.extend_from_slice(&[92, 42, 0]);
    let mut data = mem::MaybeUninit::uninit();
    let dirp = unsafe { FindFirstFileW(path.as_ptr(), data.as_mut_ptr()) };
    if dirp == INVALID_HANDLE_VALUE {
        ret.write(Err(super::iocp::last_error()));
        return WorkId::NIL;
    }
    let data = unsafe { data.assume_init() };

    struct Listdir {
        dirp: windows_sys::Win32::Foundation::HANDLE,
        first: Option<WIN32_FIND_DATAW>,
        ret: &'static IntoReturn<Result<DirEntry>>,
        work_id: WorkId,
    }

    impl Unpin for Listdir {}

    impl Future for Listdir {
        type Output = ();

        fn poll(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            // Do nothing if the data is not taken yet.
            if self.ret.is_ready() {
                return Poll::Pending;
            }

            // Poll next
            let entry = match self.first.take() {
                Some(entry) => entry,
                None => {
                    let mut data = mem::MaybeUninit::uninit();
                    if unsafe { FindNextFileW(self.dirp, data.as_mut_ptr()) }
                        == 0
                    {
                        if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                            self.ret.close();
                        } else {
                            self.ret.write(Err(super::iocp::last_error()));
                        }
                        self.work_id.wake();
                        return Poll::Ready(());
                    }
                    unsafe { data.assume_init() }
                }
            };

            // Store
            self.ret.write((&entry).try_into());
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
            unsafe { FindClose(self.dirp) };
        }
    }

    let work_id = WorkId::current();
    let future = Listdir {
        dirp,
        first: Some(data),
        ret,
        work_id,
    };
    crate::runtime::spawn_local_work(future)
}
