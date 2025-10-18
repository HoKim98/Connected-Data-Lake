use std::{ffi::CString, io, path::Path};

use io_uring::{cqueue, opcode, types};

use crate::{dma::poll::DMAPoll, fs, ops, poll_io_uring};

pub(super) const USE_ASYNC: bool = super::open_file::USE_ASYNC;

#[derive(Debug)]
pub(super) struct Context<'a> {
    #[allow(dead_code)]
    path: CString,
    ret: &'a mut Option<io::Result<()>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::Unlink<'a>) -> Option<Self> {
        let ops::opcode::Unlink { path, options, ret } = op;

        if !USE_ASYNC {
            // Close the fd
            let () = block(path, options, &mut *ret)?;

            // Store the return data
            let result = Ok(());
            *ret = Some(result);
            return None;
        }

        let dirfd = ::libc::AT_FDCWD | ::libc::AT_SYMLINK_NOFOLLOW;
        let flags = match options {
            fs::UnlinkOptions::All => todo!(),
            fs::UnlinkOptions::Directory => ::libc::AT_REMOVEDIR,
            fs::UnlinkOptions::File => 0,
        };

        let dirfd = types::Fd(dirfd);
        let path = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();

        let ctx = Self { path, ret };
        let entry = {
            let pathname = ctx.path.as_ptr();
            opcode::UnlinkAt::new(dirfd, pathname).flags(flags).build()
        };
        queue.push(entry);
        Some(ctx)
    }

    pub(super) fn poll(&mut self, _: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        poll_io_uring!(self, &entry, 0);

        // Store the return data
        let result = Ok(());
        *self.ret = Some(result);

        DMAPoll::Ready
    }
}

fn block<T>(
    path: &Path,
    options: fs::UnlinkOptions,
    ret: &mut Option<io::Result<T>>,
) -> Option<()> {
    // SAFETY: Valid syscall
    let result = ops::blocking::unlink(path, options);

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
