use std::{ffi::CString, io, mem};

use io_uring::{cqueue, opcode, types};

use crate::{
    dma::poll::DMAPoll,
    fd::{self, IntoAnyFd},
    fs, ops, poll_io_uring,
};

pub(super) const USE_ASYNC: bool = super::statx::USE_ASYNC;

pub(super) const FLAGS: i32 = super::open_file::FLAGS;

#[derive(Debug)]
enum Phase {
    OpenAt,
    Statx,
    Close,
}

#[derive(Debug)]
pub(super) struct Context<'a> {
    dirfd: types::Fd,
    error: Option<io::Error>,
    fd: Option<fd::OwnedAnyFd>,
    #[allow(dead_code)]
    open_how: Box<fs::OpenHow>,
    path: CString,
    phase: Phase,
    ret: &'a mut Option<io::Result<fs::File>>,
    statxbuf: Box<mem::MaybeUninit<::libc::statx>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::OpenFileWithStatx<'a>,
    ) -> Option<Self> {
        let ops::opcode::OpenFileWithStatx { path, options, ret } = op;

        let dirfd = ::libc::AT_FDCWD | ::libc::AT_SYMLINK_NOFOLLOW;
        let path = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();

        // NOTE: `SOCK_CLOEXEC` is not supported for direct fd.
        let flags = options.into_flags() | FLAGS;

        if !USE_ASYNC {
            // Get the fd
            let pathname = path.as_ptr();
            let fd = super::open_file::block(dirfd, pathname, flags, &mut *ret)?;

            // Get the metadata
            let metadata = super::statx::block(dirfd, pathname, &mut *ret)?;

            // Get the file
            let file = fs::File { fd, metadata };

            // Store the return data
            let result = Ok(file);
            *ret = Some(result);
            return None;
        }

        let ctx = Self {
            dirfd: types::Fd(dirfd),
            error: None,
            fd: None,
            open_how: Box::new(fs::OpenHow::new(flags)),
            path,
            phase: Phase::OpenAt,
            ret,
            statxbuf: Box::new_uninit(),
        };
        let entry = {
            let dirfd = ctx.dirfd;
            let pathname = ctx.path.as_ptr();
            super::open_file::build_openat(dirfd, pathname, &ctx.open_how)
        };
        queue.push(entry);
        Some(ctx)
    }

    fn poll_openat(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        let fd = poll_io_uring!(self, &entry);

        // Store the fd
        let fd = fd::OwnedAnyFd::IoUring(types::Fixed(fd as _));
        self.fd = Some(fd);

        // Get stat
        self.phase = Phase::Statx;
        let entry = {
            let dirfd = self.dirfd;
            let pathname = self.path.as_ptr();
            let statxbuf = self.statxbuf.as_mut_ptr().cast();
            let flags = 0;
            let mask = ::libc::STATX_MODE | ::libc::STATX_MTIME | ::libc::STATX_SIZE;
            opcode::Statx::new(dirfd, pathname, statxbuf)
                .flags(flags)
                .mask(mask)
                .build()
        };
        queue.push(entry);
        DMAPoll::Pending
    }

    fn poll_statx(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        let ret = entry.result();
        if ret != 0 {
            // Store the error.
            let error = ::std::io::Error::from_raw_os_error(-ret);
            self.error = Some(error);

            // Close the failed socket
            self.phase = Phase::Close;
            let entry = {
                let fd = self.fd.take().map(|fd| fd.into_any_fd()).unwrap();
                pin_io_uring_fd!(|fd| opcode::Close::new(fd)).build()
            };
            queue.push(entry);
            DMAPoll::Pending
        } else {
            // Get the file
            let fd = self.fd.take().unwrap();
            // SAFETY: The statxbuf is initialized, but not all
            let statx = unsafe { self.statxbuf.assume_init_ref() };
            let file = fs::File {
                fd,
                metadata: statx.into(),
            };

            // Store the return data
            let result = Ok(file);
            *self.ret = Some(result);

            DMAPoll::Ready
        }
    }

    fn poll_close(&mut self, entry: cqueue::Entry) -> DMAPoll {
        poll_io_uring!(self, &entry, 0);

        // Store the error.
        *self.ret = self.error.take().map(Err);

        DMAPoll::Ready
    }

    pub(super) fn poll(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
        match self.phase {
            Phase::OpenAt => self.poll_openat(queue, entry),
            Phase::Statx => self.poll_statx(queue, entry),
            Phase::Close => self.poll_close(entry),
        }
    }
}
