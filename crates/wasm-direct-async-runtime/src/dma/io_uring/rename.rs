use std::{ffi::CString, io};

use io_uring::{cqueue, opcode, types};

use crate::{dma::poll::DMAPoll, ops, poll_io_uring};

#[derive(Debug)]
pub(super) struct Context<'a> {
    #[allow(dead_code)]
    src: CString,
    #[allow(dead_code)]
    dst: CString,
    ret: &'a mut Option<io::Result<()>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(queue: &mut super::Queue, op: ops::opcode::Rename<'a>) -> Option<Self> {
        let ops::opcode::Rename { src, dst, ret } = op;

        let flags = ::libc::AT_FDCWD | ::libc::AT_SYMLINK_NOFOLLOW;

        let dirfd = types::Fd(flags);
        let src = CString::new(src.as_os_str().as_encoded_bytes()).unwrap();
        let dst = CString::new(dst.as_os_str().as_encoded_bytes()).unwrap();

        let ctx = Self { src, dst, ret };
        let entry = {
            let oldpath = ctx.src.as_ptr();
            let newpath = ctx.dst.as_ptr();
            opcode::RenameAt::new(dirfd, oldpath, dirfd, newpath).build()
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
