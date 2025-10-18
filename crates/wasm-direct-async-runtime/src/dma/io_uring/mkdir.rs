use std::{ffi::CString, io, path::Path};

use io_uring::{cqueue, opcode, types};

use crate::{dma::poll::DMAPoll, fs, ops};

pub(super) const USE_ASYNC: bool = super::open_file::USE_ASYNC;

// struct CPathBuf {
//     inner: Vec<u8>,
// }

// impl Default for CPathBuf {
//     fn default() -> Self {
//         Self { inner: vec![0] }
//     }
// }

// impl CPathBuf {
//     const fn as_ptr(&self) -> *const c_char {
//         self.inner.as_ptr().cast()
//     }

//     fn join<P>(&mut self, path: &P)
//     where
//         P: AsRef<str>,
//     {
//         self.inner.pop(); // drop "/0"
//         self.inner.copy_from_slice(path.as_ref().as_bytes());
//         self.inner.push('\0')
//     }
// }

#[derive(Debug)]
pub(super) struct Context<'a> {
    #[allow(dead_code)]
    path: CString,
    ret: &'a mut Option<io::Result<()>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::Mkdir<'a>) -> Option<Self> {
        let ops::opcode::Mkdir {
            path,
            recursive,
            ret,
        } = op;

        if !USE_ASYNC {
            // Close the fd
            let () = block(path, recursive, &mut *ret)?;

            // Store the return data
            let result = Ok(());
            *ret = Some(result);
            return None;
        }

        let dirfd = ::libc::AT_FDCWD | ::libc::AT_SYMLINK_NOFOLLOW;

        if recursive {
            // TODO: To be implemented!
            todo!()
        }

        let dirfd = types::Fd(dirfd);
        let path = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();

        let ctx = Self { path, ret };
        let entry = {
            let pathname = ctx.path.as_ptr();
            opcode::MkDirAt::new(dirfd, pathname)
                .mode(fs::DIR_MODE)
                .build()
        };
        queue.push(entry);
        Some(ctx)
    }

    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        let ret = entry.result();
        match ret {
            ..-17 | -16..0 => {
                // Store the error.
                let result = Err(::std::io::Error::from_raw_os_error(-ret));
                *self.ret = Some(result);

                // Complete operation.
                return crate::dma::poll::SyncPoll::DONE;
            }
            // EEXIST | Ok
            -17 | 0 => {
                debug_assert_eq!(::libc::EEXIST, 17);

                // Store the return data
                let result = Ok(());
                *self.ret = Some(result);
            }
            1.. => unreachable!(),
        }
        DMAPoll::Ready
    }
}

fn block<T>(path: &Path, recursive: bool, ret: &mut Option<io::Result<T>>) -> Option<()> {
    // SAFETY: Valid syscall
    let result = ops::blocking::mkdir(path, recursive);

    // Handle the output
    match result {
        Ok(()) => Some(()),
        Err(error) => {
            // Store the error.
            *ret = Some(Err(error));
            None
        }
    }
}
