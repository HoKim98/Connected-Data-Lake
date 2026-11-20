extern crate alloc;

use core::{
    ffi::{c_char, c_void},
    mem, ptr,
};

use windows_sys::Win32::{Networking::WinSock::*, System::IO::CancelIoEx};

use crate::{
    builtins::pipe::Pipe,
    dylib::abi::CURRENT_GUEST,
    error::{ErrorKind, bail},
    fd, net,
    primitive::{Primitive, U64Primitive},
    result::Result,
};

impl crate::builtins::socket::Socket for super::LocalIocp {
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    async fn accept_raw(&self, fd: fd::RawFd) -> Result<fd::RawFd> {
        let fd = crate::fd::validate(fd)?;
        let entry = self::accept_entry(fd).await?;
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
        let address = self::address(addr);

        // Create a new socket
        let socket = self::new_socket(SOCK_STREAM, IPPROTO_TCP).await?;

        // Bind the socket
        let ret = unsafe {
            bind(
                super::iocp::handle(socket).addr(),
                ptr::from_ref(&address).cast(),
                size_of::<SOCKADDR_IN>().try_to_i32().unwrap(),
            )
        };
        if ret != 0 {
            let error = super::iocp::from_error(
                unsafe { WSAGetLastError() }.cast_unsigned(),
            );
            // Close
            if let Err(error) = self.close(socket).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
            return Err(error);
        }

        // Complete
        Ok(socket)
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
        let address = self::address(addr);

        // Create a new socket
        let socket = self::new_socket(SOCK_DGRAM, IPPROTO_UDP).await?;

        // Bind the socket
        let ret = unsafe {
            bind(
                super::iocp::handle(socket).addr(),
                ptr::from_ref(&address).cast(),
                size_of::<SOCKADDR_IN>().try_to_i32().unwrap(),
            )
        };
        if ret != 0 {
            let error = super::iocp::from_error(
                unsafe { WSAGetLastError() }.cast_unsigned(),
            );
            // Close
            if let Err(error) = self.close(socket).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
            return Err(error);
        }

        // Complete
        Ok(socket)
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
        let _ = (path_ptr, path_len);
        bail!(
            Unsupported,
            "IOCP does not support Unix socket accept/connect"
        )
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
        let address = self::address(addr);

        // Create a new socket
        let socket = self::new_socket(SOCK_STREAM, IPPROTO_TCP).await?;

        // Bind the socket
        let local = SOCKADDR_IN {
            sin_family: AF_INET,
            ..unsafe { mem::zeroed() }
        };
        let ret = unsafe {
            bind(
                super::iocp::handle(socket).addr(),
                ptr::from_ref(&local).cast(),
                size_of::<SOCKADDR_IN>().try_to_i32().unwrap(),
            )
        };
        if ret != 0 {
            let error = super::iocp::from_error(
                unsafe { WSAGetLastError() }.cast_unsigned(),
            );
            // Close
            if let Err(error) = self.close(socket).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
            return Err(error);
        }

        // Connect
        let entry = super::Entry::new(
            super::Operation::Connect(address),
            Some(socket),
            alloc::vec::Vec::new(),
            ptr::null_mut(),
            0,
            0,
        );
        super::try_block_on(entry).await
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
        let address = self::address(addr);

        // Create a new socket
        let socket = self::new_socket(SOCK_DGRAM, IPPROTO_UDP).await?;

        // Connect
        let ret = unsafe {
            connect(
                super::iocp::handle(socket).addr(),
                ptr::from_ref(&address).cast(),
                size_of::<SOCKADDR_IN>().try_to_i32().unwrap(),
            )
        };
        if ret != 0 {
            let error = super::iocp::from_error(
                unsafe { WSAGetLastError() }.cast_unsigned(),
            );
            // Close
            if let Err(error) = self.close(socket).await {
                crate::tracing::warn!("failed to close a descriptor: {error}");
            }
            return Err(error);
        }

        // Complete
        Ok(socket)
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
        let _ = (path_ptr, path_len);
        bail!(
            Unsupported,
            "IOCP does not support Unix socket accept/connect"
        )
    }

    #[inline]
    async fn listen(&self, fd: fd::RawFd, backlog: i32) -> Result<()> {
        let socket = crate::fd::validate(fd)?;
        let ret =
            unsafe { listen(super::iocp::handle(socket).addr(), backlog) };
        if ret != 0 {
            return Err(super::iocp::from_error(
                unsafe { WSAGetLastError() }.cast_unsigned(),
            ));
        }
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

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(dst, count)? };

        let fd = crate::fd::validate(src)?;
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { dst.byte_add(state.done()).cast::<u8>() };
            let len = state
                .remaining()
                .min(1_048_576)
                .try_into()
                .unwrap_or(i32::MAX.cast_unsigned());
            super::Entry::new(
                super::Operation::Recv,
                Some(fd),
                alloc::vec::Vec::new(),
                buf,
                0,
                len,
            )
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

        let fd = crate::fd::validate(src)?;
        // SAFETY: A zeroed `SOCKADDR_IN` is a valid value
        let mut from: SOCKADDR_IN = unsafe { mem::zeroed() };
        let mut from_len = size_of::<SOCKADDR_IN>().try_to_i32().unwrap();
        let from_ptr = ptr::from_mut(&mut from);
        let from_len_ptr = ptr::from_mut(&mut from_len);
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { dst.byte_add(state.done()).cast::<u8>() };
            let len = state
                .remaining()
                .min(1_048_576)
                .try_into()
                .unwrap_or(i32::MAX.cast_unsigned());
            super::Entry::new(
                super::Operation::RecvFrom(from_ptr, from_len_ptr),
                Some(fd),
                alloc::vec::Vec::new(),
                buf,
                0,
                len,
            )
        };
        let read = super::io::AsyncPipeBuilder::default()
            .nonblock(true)
            .total_bytes(count)
            .repeat(handle)
            .await?;

        // SAFETY: the family of the socket names the field
        let ip = unsafe { from.sin_addr.S_un.S_addr };
        let raw = net::RawSocketAddr::from(net::SocketAddr {
            version: net::IpVersion::V4,
            reserved: 0,
            addr: net::SocketAddrIn {
                v4: net::SocketAddrV4 {
                    addr: net::Ipv4Addr {
                        octats: ip.to_ne_bytes(),
                    },
                    port: u16::from_be(from.sin_port),
                },
            },
        });
        // SAFETY: `addr` names a mapped slot of a raw socket address
        unsafe { addr.cast::<net::RawSocketAddr>().write_unaligned(raw) };
        Ok(read)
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

        // validate the memory boundary
        // SAFETY: impl u8: Copy
        unsafe { CURRENT_GUEST.map_slice_with_ptr(src, count)? };

        let fd = crate::fd::validate(dst)?;
        let handle = move |state: &super::io::AsyncPipeState| {
            let buf = unsafe { src.byte_add(state.done()).cast::<u8>() };
            let len = state
                .remaining()
                .min(1_048_576)
                .try_into()
                .unwrap_or(i32::MAX.cast_unsigned());
            super::Entry::new(
                super::Operation::Send,
                Some(fd),
                alloc::vec::Vec::new(),
                buf.cast_mut(),
                0,
                len,
            )
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .total_bytes(count)
            .repeat(handle)
            .await
    }

    #[inline]
    async fn shutdown(&self, fd: fd::RawFd) -> Result<()> {
        let socket = crate::fd::validate(fd)?;
        let ret =
            unsafe { shutdown(super::iocp::handle(socket).addr(), SD_BOTH) };
        if ret != 0 {
            return Err(super::iocp::from_error(
                unsafe { WSAGetLastError() }.cast_unsigned(),
            ));
        }

        // A pending overlapped receive stays pending after `shutdown`, so
        // every outstanding operation of the socket completes here, as a
        // receive after `SHUT_RDWR` ends on the other kinds.
        // SAFETY: Valid parameters
        unsafe { CancelIoEx(super::iocp::handle(socket), ptr::null()) };
        Ok(())
    }
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    level = tracing::Level::INFO,
    skip(),
))]
async fn new_socket(socket_type: i32, protocol: i32) -> Result<fd::RawFd> {
    let mut data = mem::MaybeUninit::uninit();
    let ret = unsafe { WSAStartup(0x0202, data.as_mut_ptr()) };
    if ret != 0 {
        return Err(super::iocp::from_error(ret.cast_unsigned()));
    }

    // Create a new socket
    let socket = unsafe {
        WSASocketW(
            i32::from(AF_INET),
            socket_type,
            protocol,
            ptr::null(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if socket == INVALID_SOCKET {
        let code = unsafe { WSAGetLastError() }.cast_unsigned();
        unsafe { WSACleanup() };
        return Err(super::iocp::from_error(code));
    }
    let configured = if socket_type == SOCK_STREAM {
        (|| -> Result<()> {
            static ENABLE: i32 = 1;
            // Enable REUSEADDR
            {
                let level = SOL_SOCKET;
                let optname = SO_REUSEADDR;
                let optval = &ENABLE;
                self::set_option(socket, level, optname, optval)?;
            }

            // Configure send/recv buffer size
            {
                let level = SOL_SOCKET;
                let optname = SO_SNDBUF;
                let optval = &(4 * 1048576);
                self::set_option(socket, level, optname, optval)?;
            }
            {
                let level = SOL_SOCKET;
                let optname = SO_RCVBUF;
                let optval = &(4 * 1048576);
                self::set_option(socket, level, optname, optval)?;
            }

            // Enable NODELAY
            {
                let level = IPPROTO_TCP;
                let optname = TCP_NODELAY;
                let optval = &ENABLE;
                self::set_option(socket, level, optname, optval)?;
            }
            Ok(())
        })()
    } else {
        Ok(())
    };
    if let Err(error) = configured {
        unsafe {
            closesocket(socket);
            WSACleanup();
        }
        return Err(error);
    }
    match super::iocp::attach(ptr::without_provenance_mut(socket)) {
        Ok(fd) => Ok(fd),
        Err(error) => {
            unsafe {
                closesocket(socket);
                WSACleanup();
            }
            Err(error)
        }
    }
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    level = tracing::Level::INFO,
    skip(),
))]
#[inline]
pub(super) async fn accept_entry(fd: fd::RawFd) -> Result<super::Entry> {
    let fd = crate::fd::validate(fd)?;
    if !super::iocp::is_socket(fd) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let accepted = self::new_socket(SOCK_STREAM, IPPROTO_TCP).await?;
    let buf = alloc::vec![0; 2 * (size_of::<SOCKADDR_STORAGE>() + 16)];
    Ok(super::Entry::new(
        super::Operation::Accept(Some(accepted)),
        Some(fd),
        buf,
        ptr::null_mut(),
        0,
        0,
    ))
}

fn address(addr: net::RawSocketAddr) -> SOCKADDR_IN {
    let sa: net::SocketAddr = addr.into();
    match sa.version {
        net::IpVersion::V4 => {
            let sa = unsafe { sa.addr.v4 };
            let addr = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: sa.port.to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(sa.addr.octats),
                    },
                },
                sin_zero: [0; 8],
            };
            addr
        }
    }
}

#[inline]
fn set_option(
    socket: SOCKET,
    level: i32,
    optname: i32,
    optval: &i32,
) -> Result<()> {
    let ret = unsafe {
        setsockopt(
            socket,
            level,
            optname,
            ptr::from_ref(optval).cast(),
            size_of_val(optval).try_to_i32().unwrap(),
        )
    };
    if ret != 0 {
        return Err(super::iocp::from_error(
            unsafe { WSAGetLastError() }.cast_unsigned(),
        ));
    }
    Ok(())
}
