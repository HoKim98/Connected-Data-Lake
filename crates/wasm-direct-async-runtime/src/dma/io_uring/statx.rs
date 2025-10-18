use std::{
    ffi::{CString, c_char},
    io, mem,
    os::fd::RawFd,
};

use io_uring::{cqueue, opcode, types};

use crate::{dma::poll::DMAPoll, fs, ops, poll_io_uring};

pub(super) const USE_ASYNC: bool = false;

const FLAGS: i32 = 0;
const MASK: u32 = ::libc::STATX_MODE | ::libc::STATX_MTIME | ::libc::STATX_SIZE;

#[derive(Debug)]
pub(super) struct Context<'a> {
    path: CString,
    ret: &'a mut Option<io::Result<fs::FileMetadata>>,
    statxbuf: Box<mem::MaybeUninit<::libc::statx>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::Statx<'a>) -> Option<Self> {
        let ops::opcode::Statx { path, ret } = op;

        let dirfd = ::libc::AT_FDCWD | ::libc::AT_SYMLINK_NOFOLLOW;
        let path = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();

        if !USE_ASYNC {
            let pathname = path.as_ptr();
            let metadata = block(dirfd, pathname, &mut *ret)?;

            // Store the return data
            let result = Ok(metadata);
            *ret = Some(result);
            return None;
        }

        let mut ctx = Self {
            path,
            ret,
            statxbuf: Box::new_uninit(),
        };
        let entry = {
            let dirfd = types::Fd(dirfd);
            let pathname = ctx.path.as_ptr();
            let statxbuf = ctx.statxbuf.as_mut_ptr().cast();
            opcode::Statx::new(dirfd, pathname, statxbuf)
                .flags(FLAGS)
                .mask(MASK)
                .build()
        };
        queue.push(entry);
        Some(ctx)
    }

    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        poll_io_uring!(self, &entry, 0);

        // Get the metadata
        // SAFETY: The statxbuf is initialized, but not all
        let statx = unsafe { self.statxbuf.assume_init_ref() };
        let metadata = statx.into();

        // Store the return data
        let result = Ok(metadata);
        *self.ret = Some(result);

        DMAPoll::Ready
    }
}

pub(super) fn block<T>(
    dirfd: RawFd,
    pathname: *const c_char,
    ret: &mut Option<io::Result<T>>,
) -> Option<fs::FileMetadata> {
    // SAFETY: Valid syscall
    let mut statxbuf = mem::MaybeUninit::uninit();
    let result =
        unsafe { ops::blocking::statx(dirfd, pathname, FLAGS, MASK, statxbuf.assume_init_mut()) };

    // Handle the output
    match result {
        Ok(()) => {
            // Get the metadata
            // SAFETY: The statxbuf is initialized, but not all
            let statx = unsafe { statxbuf.assume_init_ref() };
            let metadata = statx.into();

            // Store the return data
            Some(metadata)
        }
        Err(error) => {
            // Store the error.
            *ret = Some(Err(error));
            None
        }
    }
}
