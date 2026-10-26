//! Foreign serial callbacks notify a kernel socket, as core's worker pipes
//! do. Only the owning eDMA runtime polls its message queue and socket.
use alloc::{sync::Arc, vec::Vec};
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, OwnedFd},
    result::Result,
};

#[cfg(windows)]
type Socket = usize;
#[cfg(not(windows))]
type Socket = i32;

#[repr(C, align(4))]
struct Address([u8; 16]);

pub(super) struct Notify {
    socket: Socket,
    notified: AtomicBool,
}

impl Notify {
    fn new(port: u16) -> Result<Self> {
        let mut storage = Address([0u8; 16]);
        let address = &mut storage.0;
        #[cfg(target_os = "macos")]
        {
            address[0] = 16;
            address[1] = 2;
        }
        #[cfg(not(target_os = "macos"))]
        address[..2].copy_from_slice(&2u16.to_ne_bytes());
        address[2..4].copy_from_slice(&port.to_be_bytes());
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        #[cfg(not(windows))]
        unsafe {
            let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            if socket < 0 {
                bail!(Other, "serial completion notification socket failed");
            }
            let result = Self {
                socket,
                notified: AtomicBool::new(false),
            };
            if libc::fcntl(socket, libc::F_SETFL, libc::O_NONBLOCK) != 0
                || libc::fcntl(socket, libc::F_SETFD, libc::FD_CLOEXEC) != 0
                || libc::connect(socket, address.as_ptr().cast(), 16) != 0
            {
                bail!(Other, "serial completion notification setup failed");
            }
            Ok(result)
        }
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Networking::WinSock::*;
            let socket = socket(AF_INET.into(), SOCK_DGRAM, IPPROTO_UDP);
            if socket == INVALID_SOCKET {
                bail!(Other, "serial completion notification socket failed");
            }
            let result = Self {
                socket,
                notified: AtomicBool::new(false),
            };
            let mut nonblock = 1;
            if ioctlsocket(socket, FIONBIO, &mut nonblock) != 0
                || connect(socket, address.as_ptr().cast(), 16) != 0
            {
                bail!(Other, "serial completion notification setup failed");
            }
            Ok(result)
        }
    }

    pub(super) fn wake(&self, force: bool) {
        if !force && self.notified.swap(true, Ordering::AcqRel) {
            return;
        }
        // One coalesced byte, on a nonblocking loopback datagram socket. No
        // user data or runtime Waker crosses the native callback boundary.
        #[cfg(not(windows))]
        unsafe {
            libc::send(self.socket, b"x".as_ptr().cast(), 1, 0);
        }
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::Networking::WinSock::send(
                self.socket,
                b"x".as_ptr(),
                1,
                0,
            );
        }
    }
}

impl Drop for Notify {
    fn drop(&mut self) {
        #[cfg(not(windows))]
        unsafe {
            libc::close(self.socket);
        }
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::Networking::WinSock::closesocket(self.socket);
        }
    }
}

pub(super) async fn pair() -> Result<(Arc<Notify>, OwnedFd)> {
    for _ in 0..32 {
        let mut random = [0u8; 2];
        builtins::clock::fill_random(&mut random).await?;
        let port = 49152 + u16::from_le_bytes(random) % 16384;
        match builtins::socket::bind_udp(SocketAddr::from((
            [127, 0, 0, 1],
            port,
        )))
        .await
        {
            Ok(receiver) => {
                return Ok((Arc::new(Notify::new(port)?), receiver));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::AddrInUse
                        | ErrorKind::AlreadyExists
                        | ErrorKind::PermissionDenied
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    bail!(
        AddrInUse,
        "serial completion notification address is unavailable"
    )
}

// The completion sender never sees a runtime Waker: try_recv only checks
// its result. eDMA socket completion wakes the owner on its runtime thread.
pub(super) async fn receive<T>(
    socket: &OwnedFd,
    notify: &Notify,
    mut ready: impl FnMut() -> Result<Option<T>>,
) -> Result<T> {
    loop {
        if let Some(value) = ready()? {
            return Ok(value);
        }
        notify.notified.store(false, Ordering::Release);
        if let Some(value) = ready()? {
            return Ok(value);
        }
        let mut bytes = Vec::<u8>::with_capacity(1);
        builtins::socket::recv(socket.as_raw_fd(), &mut bytes, 1, true).await?;
    }
}
