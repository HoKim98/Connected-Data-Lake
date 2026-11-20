use core::{
    ffi::{c_char, c_void},
    mem, ptr,
};

use io_uring::{opcode, types};

use crate::{
    builtins::pipe::Pipe,
    consts,
    dylib::abi::CURRENT_GUEST,
    edma::blocking::socket::{
        SocketAddr, address_family, raw_sockaddr, setsockopts, socket_len,
        unix_sockaddr,
    },
    fd, net,
    primitive::{Primitive, U64Primitive},
    result::Result,
};

impl crate::builtins::socket::Socket for super::LocalIoUring {
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async fn accept_raw(&self, fd: fd::RawFd) -> Result<fd::RawFd> {
        let fd = types::Fd(crate::fd::validate(fd)?);
        let addr = ptr::null_mut();
        let addrlen = ptr::null_mut();
        let entry = opcode::Accept::new(fd, addr, addrlen).build();
        super::try_block_on(entry).await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    async fn bind_tcp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd> {
        // Define a protocol
        let domain = consts::AF_INET;
        let socket_type = consts::SOCK_CLOEXEC | consts::SOCK_STREAM;
        let protocol = consts::IPPROTO_IP;

        // Create a new socket
        let family = address_family(domain)?;
        let (address, addrlen) = SocketAddr::new(addr.into(), family);
        let addrlen = socket_len(addrlen)?;
        let optlen = socket_len(size_of::<i32>())?;
        let entry = opcode::Socket::new(domain, socket_type, protocol).build();
        let fd = types::Fd(super::try_block_on(entry).await?);

        let setsockopt = |level: i32, optname: i32, optval: &i32| {
            let level = level.cast_unsigned();
            let optname = optname.cast_unsigned();
            let optval = ptr::from_ref(optval).cast();
            let entry =
                opcode::SetSockOpt::new(fd, level, optname, optval, optlen)
                    .build();
            super::spawn_link(entry)
        };
        setsockopts!(setsockopt);

        // Bind the socket
        let entry = {
            let address = ptr::from_ref(&address).cast();
            opcode::Bind::new(fd, address, addrlen).build()
        };
        if let Err(error) = super::try_block_on(entry).await {
            // Close
            if let Err(error) = self.close(fd.0).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
            return Err(error);
        }

        // Complete
        Ok(fd.0)
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    async fn bind_udp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd> {
        // Define a protocol
        let domain = consts::AF_INET;
        let socket_type = consts::SOCK_CLOEXEC | consts::SOCK_DGRAM;
        let protocol = consts::IPPROTO_IP;

        // Create a new socket
        let family = address_family(domain)?;
        let (address, addrlen) = SocketAddr::new(addr.into(), family);
        let addrlen = socket_len(addrlen)?;
        let entry = opcode::Socket::new(domain, socket_type, protocol).build();
        let fd = types::Fd(super::try_block_on(entry).await?);

        // Bind the socket
        let entry = {
            let address = ptr::from_ref(&address).cast();
            opcode::Bind::new(fd, address, addrlen).build()
        };
        if let Err(error) = super::try_block_on(entry).await {
            // Close
            if let Err(error) = self.close(fd.0).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
            return Err(error);
        }

        // Complete
        Ok(fd.0)
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    async unsafe fn bind_unix_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<fd::RawFd> {
        // Define a protocol
        let domain = consts::AF_UNIX;
        let socket_type = consts::SOCK_CLOEXEC | consts::SOCK_STREAM;
        let protocol = consts::IPPROTO_IP;

        // Create a new socket
        let (address, addrlen) = unix_sockaddr(path_ptr, path_len)?;
        let entry = opcode::Socket::new(domain, socket_type, protocol).build();
        let fd = types::Fd(super::try_block_on(entry).await?);

        // Bind the socket
        let entry = {
            let address = ptr::from_ref(&address).cast();
            opcode::Bind::new(fd, address, addrlen).build()
        };
        if let Err(error) = super::try_block_on(entry).await {
            // Close
            if let Err(error) = self.close(fd.0).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
            return Err(error);
        }

        // Complete
        Ok(fd.0)
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    async fn connect_tcp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd> {
        // Define a protocol
        let domain = consts::AF_INET;
        let socket_type = consts::SOCK_CLOEXEC | consts::SOCK_STREAM;
        let protocol = consts::PROT_NONE;

        // Create a new socket
        let family = address_family(domain)?;
        let (address, addrlen) = SocketAddr::new(addr.into(), family);
        let addrlen = socket_len(addrlen)?;
        let entry = opcode::Socket::new(domain, socket_type, protocol).build();
        let fd = types::Fd(super::try_block_on(entry).await?);

        // Connect
        let entry = {
            let address = ptr::from_ref(&address).cast();
            opcode::Connect::new(fd, address, addrlen).build()
        };
        if let Err(error) = super::try_block_on(entry).await {
            // Close
            if let Err(error) = self.close(fd.0).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
            return Err(error);
        }

        // Complete
        Ok(fd.0)
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    async fn connect_udp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd> {
        // Define a protocol
        let domain = consts::AF_INET;
        let socket_type = consts::SOCK_CLOEXEC | consts::SOCK_DGRAM;
        let protocol = consts::PROT_NONE;

        // Create a new socket
        let family = address_family(domain)?;
        let (address, addrlen) = SocketAddr::new(addr.into(), family);
        let addrlen = socket_len(addrlen)?;
        let entry = opcode::Socket::new(domain, socket_type, protocol).build();
        let fd = types::Fd(super::try_block_on(entry).await?);

        // Connect
        let entry = {
            let address = ptr::from_ref(&address).cast();
            opcode::Connect::new(fd, address, addrlen).build()
        };
        if let Err(error) = super::try_block_on(entry).await {
            // Close
            if let Err(error) = self.close(fd.0).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
            return Err(error);
        }

        // Complete
        Ok(fd.0)
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    async unsafe fn connect_unix_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<fd::RawFd> {
        // Define a protocol
        let domain = consts::AF_UNIX;
        let socket_type = consts::SOCK_CLOEXEC | consts::SOCK_STREAM;
        let protocol = consts::PROT_NONE;

        // Create a new socket
        let (address, addrlen) = unix_sockaddr(path_ptr, path_len)?;
        let entry = opcode::Socket::new(domain, socket_type, protocol).build();
        let fd = types::Fd(super::try_block_on(entry).await?);

        // Connect
        let entry = {
            let address = ptr::from_ref(&address).cast();
            opcode::Connect::new(fd, address, addrlen).build()
        };
        if let Err(error) = super::try_block_on(entry).await {
            // Close
            if let Err(error) = self.close(fd.0).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
            return Err(error);
        }

        // Complete
        Ok(fd.0)
    }

    #[inline]
    async fn listen(&self, fd: fd::RawFd, backlog: i32) -> Result<()> {
        let fd = types::Fd(crate::fd::validate(fd)?);
        let entry = opcode::Listen::new(fd, backlog).build();
        let ret = super::try_block_on(entry).await?;
        debug_assert_eq!(ret, 0); // SUCCESS
        Ok(())
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn recv_raw(
        &self,
        src: fd::RawFd,
        dst: *mut c_void,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        // do nothing if the count is zero
        if count == 0 {
            return Ok(0);
        }

        // skip using io-uring for small non-blocking I/O
        if nonblock && self.force_nonblock() {
            return unsafe {
                crate::edma::blocking::socket::recv_raw(
                    src, dst, count, nonblock,
                )
            }
            .await;
        }

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(dst, count)? };

        let fd = types::Fd(crate::fd::validate(src)?);
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { dst.byte_add(state.done()).cast::<u8>() };
            let len = state.remaining().try_into().unwrap_or(u32::MAX);
            let flags = 0;
            opcode::Recv::new(fd, buf, len).flags(flags).build()
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .total_bytes(count)
            .repeat(handle)
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn recv_from_raw(
        &self,
        src: fd::RawFd,
        dst: *mut c_void,
        count: u64,
        addr: *mut c_void,
    ) -> Result<u64> {
        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(dst, count)? };
        let addr_len = size_of::<net::RawSocketAddr>().to_u64();
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(addr, addr_len)? };

        let fd = types::Fd(crate::fd::validate(src)?);
        // SAFETY: A zeroed `sockaddr_in` is a valid value
        let mut from: ::libc::sockaddr_in = unsafe { mem::zeroed() };
        let mut iov = ::libc::iovec {
            iov_base: dst,
            iov_len: count.to_usize_or_max(),
        };
        // SAFETY: A zeroed `msghdr` is a valid value
        let mut msg: ::libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = ptr::from_mut(&mut from).cast();
        msg.msg_namelen = socket_len(size_of::<::libc::sockaddr_in>())?;
        msg.msg_iov = ptr::from_mut(&mut iov);
        msg.msg_iovlen = 1;
        let entry = opcode::RecvMsg::new(fd, ptr::from_mut(&mut msg)).build();
        let read = super::try_block_on(entry).await?;

        // SAFETY: `addr` names a mapped slot of a raw socket address
        unsafe {
            addr.cast::<net::RawSocketAddr>()
                .write_unaligned(raw_sockaddr(&from));
        }
        Ok(u64::from(read.cast_unsigned()))
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async unsafe fn send_raw(
        &self,
        src: *const c_void,
        dst: fd::RawFd,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        // do nothing if the count is zero
        if count == 0 {
            return Ok(0);
        }

        // skip using io-uring for small non-blocking I/O
        if nonblock && self.force_nonblock() {
            return unsafe {
                crate::edma::blocking::socket::send_raw(
                    src, dst, count, nonblock,
                )
            }
            .await;
        }

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(src, count)? };

        let fd = types::Fd(crate::fd::validate(dst)?);
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { src.byte_add(state.done()).cast::<u8>() };
            let len = state.remaining().try_into().unwrap_or(u32::MAX);
            let flags = consts::MSG_NOSIGNAL;
            opcode::Send::new(fd, buf, len).flags(flags).build()
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .total_bytes(count)
            .repeat(handle)
            .await
    }

    #[inline]
    async fn shutdown(&self, fd: fd::RawFd) -> Result<()> {
        let fd = types::Fd(crate::fd::validate(fd)?);
        let entry = opcode::Shutdown::new(fd, consts::SHUT_RDWR).build();
        let ret = super::try_block_on(entry).await?;
        debug_assert_eq!(ret, 0); // SUCCESS
        Ok(())
    }
}
