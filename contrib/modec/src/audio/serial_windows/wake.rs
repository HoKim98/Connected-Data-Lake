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

#[cfg(not(windows))]
const AF_INET: i32 = 2;
#[cfg(not(windows))]
const FD_CLOEXEC: i32 = 1;
#[cfg(not(windows))]
const F_SETFD: i32 = 2;
#[cfg(not(windows))]
const F_SETFL: i32 = 4;
#[cfg(not(windows))]
const O_NONBLOCK: i32 = cfg_select! {
    target_os = "macos" => 4,
    _ => 2048,
};
#[cfg(not(windows))]
const SOCK_DGRAM: i32 = 2;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const _: () = const {
    assert!(AF_INET == ::AF_INET);
    assert!(FD_CLOEXEC == ::FD_CLOEXEC);
    assert!(F_SETFD == ::F_SETFD);
    assert!(F_SETFL == ::F_SETFL);
    assert!(O_NONBLOCK == ::O_NONBLOCK);
    assert!(SOCK_DGRAM == ::SOCK_DGRAM);
};

type Socket = cfg_select! {
    windows => usize,
    _ => i32,
};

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
        cfg_select! {
            target_os = "macos" => {
                address[0] = 16;
                address[1] = 2;
            }
            _ => {
                address[..2].copy_from_slice(&2u16.to_ne_bytes());
            }
        }
        address[2..4].copy_from_slice(&port.to_be_bytes());
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        cfg_select! {
            windows => unsafe {
                use windows_sys::Win32::Networking::WinSock::*;
                let socket = socket(AF_INET.into(), SOCK_DGRAM, IPPROTO_UDP);
                if socket == INVALID_SOCKET {
                    bail!(
                        Other,
                        "serial completion notification socket failed"
                    );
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
            },
            _ => unsafe {
                let socket = libc::socket(AF_INET, SOCK_DGRAM, 0);
                if socket < 0 {
                    bail!(
                        Other,
                        "serial completion notification socket failed"
                    );
                }
                let result = Self {
                    socket,
                    notified: AtomicBool::new(false),
                };
                if libc::fcntl(socket, F_SETFL, O_NONBLOCK) != 0
                    || libc::fcntl(socket, F_SETFD, FD_CLOEXEC) != 0
                    || libc::connect(socket, address.as_ptr().cast(), 16) != 0
                {
                    bail!(Other, "serial completion notification setup failed");
                }
                Ok(result)
            },
        }
    }

    pub(super) fn wake(&self, force: bool) {
        if !force && self.notified.swap(true, Ordering::AcqRel) {
            return;
        }
        // One coalesced byte, on a nonblocking loopback datagram socket. No
        // user data or runtime Waker crosses the native callback boundary.
        cfg_select! {
            windows => unsafe {
                windows_sys::Win32::Networking::WinSock::send(
                    self.socket,
                    b"x".as_ptr(),
                    1,
                    0,
                );
            },
            _ => unsafe {
                libc::send(self.socket, b"x".as_ptr().cast(), 1, 0);
            },
        }
    }
}

impl Drop for Notify {
    fn drop(&mut self) {
        cfg_select! {
            windows => unsafe {
                windows_sys::Win32::Networking::WinSock::closesocket(
                    self.socket,
                );
            },
            _ => unsafe {
                libc::close(self.socket);
            },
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
