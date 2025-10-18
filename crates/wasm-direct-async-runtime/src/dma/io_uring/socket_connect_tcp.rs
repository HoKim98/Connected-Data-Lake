use std::io;

use io_uring::{cqueue, opcode, types};

use crate::{
    dma::poll::DMAPoll,
    fd::{self, AsAnyFd, IntoAnyFd},
    net::socket::SocketAddr,
    ops, poll_io_uring,
};

#[derive(Debug)]
enum Phase {
    Socket,
    Connect,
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
        op: ops::opcode::SocketConnectTcp<'a>,
    ) -> Option<Self> {
        let ops::opcode::SocketConnectTcp { addr, ret } = op;

        let domain = ::libc::AF_INET;
        // NOTE: `SOCK_CLOEXEC` is not supported for direct fd.
        let socket_type = ::libc::SOCK_STREAM | ::libc::SOCK_NONBLOCK;
        let protocol = ::libc::PROT_NONE;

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
            let file_index = types::DestinationSlot::auto_target();
            let flags = 0; // Linux 6.17: The flags argument are currently unused.
            opcode::Socket::new(domain, socket_type, protocol)
                .file_index(Some(file_index))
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

        // Store the fd
        let fd = fd::OwnedAnyFd::IoUring(types::Fixed(fd as _));
        self.fd = Some(fd);
        let fd = self.fd.as_ref().map(|fd| fd.as_any_fd()).unwrap();

        // Connect to the address
        self.phase = Phase::Connect;
        let entry = {
            let addr = Box::as_ptr(&self.addr).cast();
            let addrlen = self.addrlen;
            pin_io_uring_fd!(|fd| opcode::Connect::new(fd, addr, addrlen)).build()
        };
        queue.push(entry);
        DMAPoll::Pending
    }

    fn poll_connect(&mut self, queue: &mut super::Queue, entry: cqueue::Entry) -> DMAPoll {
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
            Phase::Connect => self.poll_connect(queue, entry),
            Phase::Close => self.poll_close(entry),
        }
    }
}
