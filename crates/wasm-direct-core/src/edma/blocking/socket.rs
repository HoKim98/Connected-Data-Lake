use core::{ffi::c_void, fmt, ptr};

use crate::{dylib::abi::CURRENT_GUEST, fd, net, result::Result};

pub(crate) macro setsockopts {
    ($setsockopt:ident) => {
        // Define well-known values
        static DISABLE: i32 = 0;
        static ENABLE: i32 = 1;

        // Enable REUSEADDR
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_REUSEADDR;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval)
        }
        // Enable REUSEPORT
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_REUSEPORT;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval)
        }

        // Configure send/recv buffer size
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_SNDBUF;
            let optval = &(4 * 1048576);
            $setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_RCVBUF;
            let optval = &(4 * 1048576);
            $setsockopt(level, optname, optval)
        }

        // Enable NODELAY
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_NODELAY;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::SOL_TCP;
            let optname = ::libc::TCP_CORK;
            let optval = &DISABLE;
            $setsockopt(level, optname, optval)
        }

        // Enable FASTOPEN
        {
            let level = ::libc::SOL_TCP;
            let optname = ::libc::TCP_FASTOPEN;
            let optval = &(32 * 1024);
            $setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_FASTOPEN_CONNECT;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval)
        }

        // Enable QUICKACK
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_QUICKACK;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval)
        }

        // Enable KEEPALIVE
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_KEEPALIVE;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_KEEPIDLE;
            let optval = &15;
            $setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_KEEPCNT;
            let optval = &5;
            $setsockopt(level, optname, optval)
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_KEEPINTVL;
            let optval = &15;
            $setsockopt(level, optname, optval)
        }

        // Configure USER_TIMEOUT
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_USER_TIMEOUT;
            let optval = &(10 * 60 * 1000);
            $setsockopt(level, optname, optval)
        }
    },
    ($setsockopt:ident .await) => {
        // Define well-known values
        static DISABLE: i32 = 0;
        static ENABLE: i32 = 1;

        // Enable REUSEADDR
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_REUSEADDR;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval).await?
        }
        // Enable REUSEPORT
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_REUSEPORT;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval).await?
        }

        // Configure send/recv buffer size
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_SNDBUF;
            let optval = &(4 * 1048576);
            $setsockopt(level, optname, optval).await?
        }
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_RCVBUF;
            let optval = &(4 * 1048576);
            $setsockopt(level, optname, optval).await?
        }

        // Enable NODELAY
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_NODELAY;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval).await?
        }
        {
            let level = ::libc::SOL_TCP;
            let optname = ::libc::TCP_CORK;
            let optval = &DISABLE;
            $setsockopt(level, optname, optval).await?
        }

        // Enable FASTOPEN
        {
            let level = ::libc::SOL_TCP;
            let optname = ::libc::TCP_FASTOPEN;
            let optval = &(32 * 1024);
            $setsockopt(level, optname, optval).await?
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_FASTOPEN_CONNECT;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval).await?
        }

        // Enable QUICKACK
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_QUICKACK;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval).await?
        }

        // Enable KEEPALIVE
        {
            let level = ::libc::SOL_SOCKET;
            let optname = ::libc::SO_KEEPALIVE;
            let optval = &ENABLE;
            $setsockopt(level, optname, optval).await?
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_KEEPIDLE;
            let optval = &15;
            $setsockopt(level, optname, optval).await?
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_KEEPCNT;
            let optval = &5;
            $setsockopt(level, optname, optval).await?
        }
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_KEEPINTVL;
            let optval = &15;
            $setsockopt(level, optname, optval).await?
        }

        // Configure USER_TIMEOUT
        {
            let level = ::libc::IPPROTO_TCP;
            let optname = ::libc::TCP_USER_TIMEOUT;
            let optval = &(10 * 60 * 1000);
            $setsockopt(level, optname, optval).await?
        }
    },
}

/// A union of available socket addresses.
/// It's reference can be used as [::libc::sockaddr].
pub(crate) union SocketAddr {
    #[expect(
        dead_code,
        reason = "the union exists to hand `::libc` a `sockaddr` \
pointer, so the field carries the storage and the layout while the \
kernel side performs the read"
    )]
    v4: ::libc::sockaddr_in,
}

impl fmt::Debug for SocketAddr {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocketAddr").finish()
    }
}

impl SocketAddr {
    #[inline]
    pub(crate) const fn new(sa: net::SocketAddr, family: u16) -> (Self, usize) {
        match sa.version {
            net::IpVersion::V4 => {
                let sa = unsafe { sa.addr.v4 };
                let addr = SocketAddr {
                    v4: ::libc::sockaddr_in {
                        sin_family: family,
                        sin_port: ::libc::htons(sa.port),
                        sin_addr: ::libc::in_addr {
                            s_addr: u32::from_ne_bytes(sa.addr.octats),
                        },
                        sin_zero: [0; 8],
                    },
                };
                let addrlen = size_of::<::libc::sockaddr_in>();
                (addr, addrlen)
            }
        }
    }
}

#[::wasm_direct_bindgen::attribute_blocking]
impl crate::builtins::socket::Socket for super::Blocking {
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async fn accept_raw(&self, fd: fd::RawFd) -> Result<fd::RawFd> {
        let fd = crate::fd::validate(fd)?;
        let address = ptr::null_mut();
        let address_len = ptr::null_mut();
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::accept(fd, address, address_len)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_fd()
            .await
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async fn bind_tcp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd> {
        // Define a protocol
        let domain = ::libc::AF_INET;
        let ty =
            ::libc::SOCK_CLOEXEC | ::libc::SOCK_NONBLOCK | ::libc::SOCK_STREAM;
        let protocol = ::libc::IPPROTO_IP;

        // Create a new socket
        let family = domain as u16;
        let (address, addrlen) = SocketAddr::new(addr.into(), family);
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::socket(domain, ty, protocol)
        };
        let socket = super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_fd()
            .block_once()?;

        let setsockopt =
            async |level: i32, optname: i32, optval: &i32| -> Result<()> {
                let level = level as _;
                let name = optname as _;
                let option_len = size_of_val(optval) as _;
                let value = (optval as *const i32).cast();
                // SAFETY: Valid parameters
                let handle = move || unsafe {
                    ::libc::setsockopt(socket, level, name, value, option_len)
                };
                match super::asyncify::AsyncifyBuilder::default()
                    .repeat(handle)
                    .return_ok()
                    .block_once()
                {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        // Close
                        let _ = super::pipe::close(socket).await;
                        Err(error)
                    }
                }
            };
        setsockopts!(setsockopt.await);

        // Bind the socket
        let handle = move || unsafe {
            let address = (&address as *const SocketAddr).cast();
            let addrlen = addrlen as _;
            // SAFETY: Valid parameters
            ::libc::bind(socket, address, addrlen)
        };
        if let Err(error) = super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .block_once()
        {
            // Close
            let _ = super::pipe::close(socket).await;
            return Err(error);
        }

        // Complete
        Ok(socket)
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async fn connect_tcp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd> {
        // Define a protocol
        let domain = ::libc::AF_INET;
        let ty =
            ::libc::SOCK_CLOEXEC | ::libc::SOCK_NONBLOCK | ::libc::SOCK_STREAM;
        let protocol = ::libc::PROT_NONE;

        // Create a new socket
        let family = domain as u16;
        let (address, addrlen) = SocketAddr::new(addr.into(), family);
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::socket(domain, ty, protocol)
        };
        let socket = super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_fd()
            .block_once()?;

        // Connect
        //
        // `address` is a local of this `async fn`, so a raw pointer taken to
        // it here names a stack slot the future is free to relocate before the
        // `.await` below resumes. Linux reads the stale bytes as `AF_UNSPEC`,
        // which dissolves the association and resets an established connection
        // instead of completing it, so the retried closure owns the address and
        // takes its pointer fresh on every call. `bind_tcp_raw` keeps the
        // borrow because `block_once` never yields.
        let addrlen = addrlen as _;
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::connect(socket, (&raw const address).cast(), addrlen)
        };
        if let Err(error) = super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .await
        {
            // Close
            let _ = super::pipe::close(socket).await;
            return Err(error);
        }

        // Complete
        Ok(socket)
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    async fn listen(&self, fd: fd::RawFd, backlog: i32) -> Result<()> {
        let fd = crate::fd::validate(fd)?;
        let handle = move || unsafe {
            // SAFETY: Valid parameters
            ::libc::listen(fd, backlog)
        };
        super::asyncify::AsyncifyBuilder::default()
            .repeat(handle)
            .return_ok()
            .block_once()
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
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
            let buf = unsafe { dst.byte_add(state.done()) };
            let count = state.remaining();
            let flags = ::libc::MSG_DONTWAIT;
            // SAFETY: Valid parameters
            unsafe { ::libc::recv(fd, buf, count, flags) }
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
        err(Display),
    ))]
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
            let buf = unsafe { src.byte_add(state.done()) };
            let count = state.remaining();
            let flags = ::libc::MSG_DONTWAIT | ::libc::MSG_NOSIGNAL;
            // SAFETY: Valid parameters
            unsafe { ::libc::send(fd, buf, count, flags) }
        };
        super::io::AsyncPipeBuilder::default()
            .nonblock(nonblock)
            .total_bytes(count)
            .repeat(handle)
            .await
    }
}
