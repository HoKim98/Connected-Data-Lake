use std::{io, os::fd::FromRawFd};

use crate::{block_on, fd, net::socket::SocketAddr};

pub fn socket_bind_tcp(addr: ::std::net::SocketAddr) -> io::Result<fd::OwnedAnyFd> {
    let domain = ::libc::AF_INET;
    let ty = ::libc::SOCK_CLOEXEC | ::libc::SOCK_NONBLOCK | ::libc::SOCK_STREAM;
    let protocol = ::libc::IPPROTO_IP;

    let family = domain as _;
    let (address, addrlen) = SocketAddr::new(addr, family);

    // Create a new socket
    let socket = block_on!(socket {
        unsafe { ::libc::socket(domain, ty, protocol) }
    })?;

    // Define well-known values
    static DISABLE: i32 = 0;
    static ENABLE: i32 = 1;

    let setsockopt = |level: i32, optname: i32, optval: &i32| -> io::Result<()> {
        let level = level as _;
        let name = optname as _;
        let option_len = size_of_val(optval) as _;
        let value = (optval as *const i32).cast();
        block_on!(setsockopt == 0 {
            unsafe { ::libc::setsockopt(socket, level, name, value, option_len) }
        })
    };

    // Enable REUSEADDR
    {
        let level = ::libc::SOL_SOCKET;
        let optname = ::libc::SO_REUSEADDR;
        let optval = &ENABLE;
        setsockopt(level, optname, optval)?
    }
    // Enable REUSEPORT
    {
        let level = ::libc::SOL_SOCKET;
        let optname = ::libc::SO_REUSEPORT;
        let optval = &ENABLE;
        setsockopt(level, optname, optval)?
    }

    // Configure send/recv buffer size
    {
        let level = ::libc::SOL_SOCKET;
        let optname = ::libc::SO_SNDBUF;
        let optval = &(4 * 1048576);
        setsockopt(level, optname, optval)?
    }
    {
        let level = ::libc::SOL_SOCKET;
        let optname = ::libc::SO_RCVBUF;
        let optval = &(4 * 1048576);
        setsockopt(level, optname, optval)?
    }

    // Enable NODELAY
    {
        let level = ::libc::IPPROTO_TCP;
        let optname = ::libc::TCP_NODELAY;
        let optval = &ENABLE;
        setsockopt(level, optname, optval)?
    }
    {
        let level = ::libc::SOL_TCP;
        let optname = ::libc::TCP_CORK;
        let optval = &DISABLE;
        setsockopt(level, optname, optval)?
    }

    // Enable FASTOPEN
    {
        let level = ::libc::SOL_TCP;
        let optname = ::libc::TCP_FASTOPEN;
        let optval = &(32 * 1024);
        setsockopt(level, optname, optval)?
    }
    {
        let level = ::libc::IPPROTO_TCP;
        let optname = ::libc::TCP_FASTOPEN_CONNECT;
        let optval = &ENABLE;
        setsockopt(level, optname, optval)?
    }

    // Enable QUICKACK
    {
        let level = ::libc::IPPROTO_TCP;
        let optname = ::libc::TCP_QUICKACK;
        let optval = &ENABLE;
        setsockopt(level, optname, optval)?
    }

    // Enable KEEPALIVE
    {
        let level = ::libc::SOL_SOCKET;
        let optname = ::libc::SO_KEEPALIVE;
        let optval = &ENABLE;
        setsockopt(level, optname, optval)?
    }
    {
        let level = ::libc::IPPROTO_TCP;
        let optname = ::libc::TCP_KEEPIDLE;
        let optval = &15;
        setsockopt(level, optname, optval)?
    }
    {
        let level = ::libc::IPPROTO_TCP;
        let optname = ::libc::TCP_KEEPCNT;
        let optval = &5;
        setsockopt(level, optname, optval)?
    }
    {
        let level = ::libc::IPPROTO_TCP;
        let optname = ::libc::TCP_KEEPINTVL;
        let optval = &15;
        setsockopt(level, optname, optval)?
    }

    // Configure USER_TIMEOUT
    {
        let level = ::libc::IPPROTO_TCP;
        let optname = ::libc::TCP_USER_TIMEOUT;
        let optval = &(10 * 60 * 1000);
        setsockopt(level, optname, optval)?
    }

    // Bind the socket
    block_on!(socket_bind_tcp == 0 {
        let address = (&address as *const SocketAddr).cast();
        let addrlen = addrlen as _;
        unsafe { ::libc::bind(socket, address, addrlen) }
    })?;

    // Store the return data
    // SAFETY: The socket is open.
    Ok(unsafe { FromRawFd::from_raw_fd(socket) })
}
