use std::{io, os::fd::FromRawFd};

use io_uring::{cqueue, opcode, squeue, types};

use crate::{
    dma::poll::DMAPoll,
    fd::{self, AsAnyFd, IntoAnyFd},
    net::socket::SocketAddr,
    ops, poll_io_uring,
};

pub(super) const ALLOCATE_FILE_INDEX: bool = true;

#[derive(Debug)]
enum Phase {
    Socket,
    Bind,
    Close,
}

#[derive(Debug)]
pub(super) struct Context<'a> {
    addr: Box<SocketAddr>,
    addrlen: u32,
    error: Option<io::Error>,
    fd: Option<fd::OwnedAnyFd>,
    phase: Phase,
    ret: &'a mut Option<io::Result<fd::OwnedAnyFd>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(
        queue: &mut super::Queue,
        op: ops::opcode::SocketBindTcp<'a>,
    ) -> Option<Self> {
        let ops::opcode::SocketBindTcp { addr, ret } = op;

        let domain = ::libc::AF_INET;
        // NOTE: `SOCK_CLOEXEC` is not supported for direct fd.
        let mut socket_type = ::libc::SOCK_STREAM | ::libc::SOCK_NONBLOCK;
        if !ALLOCATE_FILE_INDEX {
            socket_type |= ::libc::SOCK_CLOEXEC;
        }
        let protocol = ::libc::IPPROTO_IP;

        let family = domain as _;
        let (addr, addrlen) = SocketAddr::new(addr, family);

        let ctx = Self {
            addr: Box::new(addr),
            addrlen: addrlen as _,
            error: None,
            fd: None,
            phase: Phase::Socket,
            ret,
        };
        let entry = {
            let file_index = if ALLOCATE_FILE_INDEX {
                Some(types::DestinationSlot::auto_target())
            } else {
                None
            };
            let flags = 0; // Linux 6.17: The flags argument are currently unused.
            opcode::Socket::new(domain, socket_type, protocol)
                .file_index(file_index)
                .flags(flags)
                .build()
        };
        queue.push(entry);
        Some(ctx)
    }

    pub(super) fn poll_socket(
        &mut self,
        queue: &mut super::Queue,
        entry: cqueue::Entry,
    ) -> DMAPoll {
        let fd = poll_io_uring!(self, &entry);

        // Get the fd
        let fd = if ALLOCATE_FILE_INDEX {
            fd::OwnedAnyFd::IoUring(types::Fixed(fd as _))
        } else {
            // SAFETY: The socket is open.
            unsafe { FromRawFd::from_raw_fd(fd) }
        };

        // Store the fd
        self.fd = Some(fd);
        let fd = self.fd.as_ref().map(|fd| fd.as_any_fd()).unwrap();

        // Define well-known values
        static DISABLE: i32 = 0;
        static ENABLE: i32 = 1;

        let mut setsockopt = |level: i32, optname: i32, optval: &i32| {
            queue.push({
                let level = level as _;
                let optname = optname as _;
                let optlen = size_of_val(optval) as _;
                let optval = (optval as *const i32).cast();
                let flags = squeue::Flags::IO_LINK | squeue::Flags::SKIP_SUCCESS;
                pin_io_uring_fd!(|fd| opcode::SetSockOpt::new(fd, level, optname, optval, optlen))
                    .build()
                    .flags(flags)
            })
        };

        // Enable REUSEADDR
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_REUSEADDR;
            let optval = &ENABLE;
            setsockopt(level, optname, optval)
        }
        // Enable REUSEPORT
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_REUSEPORT;
            let optval = &ENABLE;
            setsockopt(level, optname, optval)
        }

        // Configure send/recv buffer size
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_SNDBUF;
            let optval = &(4 * 1048576);
            setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_SNDBUF;
            let optval = &(4 * 1048576);
            setsockopt(level, optname, optval)
        }

        // Enable NODELAY
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_NODELAY;
            let optval = &ENABLE;
            setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::SOL_TCP;
            let optname = ::libc::TCP_CORK;
            let optval = &DISABLE;
            setsockopt(level, optname, optval)
        }

        // Enable FASTOPEN
        {
            let level = ::libc::SOL_TCP;
            let optname = ::libc::TCP_FASTOPEN;
            let optval = &(32 * 1024);
            setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_FASTOPEN_CONNECT;
            let optval = &ENABLE;
            setsockopt(level, optname, optval)
        }

        // Enable QUICKACK
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_QUICKACK;
            let optval = &ENABLE;
            setsockopt(level, optname, optval)
        }

        // Enable KEEPALIVE
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_KEEPALIVE;
            let optval = &ENABLE;
            setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_KEEPIDLE;
            let optval = &15;
            setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_KEEPCNT;
            let optval = &5;
            setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_KEEPINTVL;
            let optval = &15;
            setsockopt(level, optname, optval)
        }

        // Configure USER_TIMEOUT
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_USER_TIMEOUT;
            let optval = &(10 * 60 * 1000);
            setsockopt(level, optname, optval)
        }

        // Bind the socket
        self.phase = Phase::Bind;
        let entry = {
            let addr = Box::as_ptr(&self.addr).cast();
            let addrlen = self.addrlen;
            pin_io_uring_fd!(|fd| opcode::Bind::new(fd, addr, addrlen)).build()
        };
        queue.push(entry);
        DMAPoll::Pending
    }

    fn poll_bind(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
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
            // Get the fd
            let fd = self.fd.take().unwrap();

            // Store the return data
            let result = Ok(fd);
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
            Phase::Socket => self.poll_socket(queue, entry),
            Phase::Bind => self.poll_bind(queue, entry),
            Phase::Close => self.poll_close(entry),
        }
    }
}
