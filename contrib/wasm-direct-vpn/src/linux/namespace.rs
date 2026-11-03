//! A controller-owned network namespace carries only its VPN devices.

use super::{exchange_on, socket};
use crate::consts::linux::*;
use alloc::vec::Vec;
use wasm_direct_core::{
    builtins,
    error::Error,
    fd::{AsRawFd, FromRawFd, OwnedFd},
    result::Result,
};

// 교시: "검증 머신의 네트워크 설정은 VPN 및 이에 수반되는 라우팅을
// 제외하곤 변경할 수 없으며, VPN 설정은 컨트롤러 종료나 재부팅 혹은
// 컨테이너 재시작 시 휘발되도록 보장되어야 한다."
// The namespace has no filesystem mount or other process owner. Closing
// these descriptors destroys its WireGuard device and both veth endpoints.
pub(super) struct Namespace {
    pub(super) descriptor: OwnedFd,
    route: OwnedFd,
    generic: OwnedFd,
}

impl Namespace {
    pub(super) async fn open() -> Result<Self> {
        // SAFETY: Namespace creation and descriptor bootstrap are a single
        // synchronous OS operation. The original thread namespace is restored
        // before any eDMA submission or cooperative scheduler yield.
        let original = unsafe {
            owned(libc::open(
                CURRENT_NETNS.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            ))?
        };
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(Error::last_os_error());
        }
        let opened: Result<(Self, OwnedFd)> = (|| {
            let descriptor = unsafe {
                owned(libc::open(
                    CURRENT_NETNS.as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC,
                ))?
            };
            let forward = unsafe {
                owned(libc::open(
                    IP_FORWARD.as_ptr(),
                    libc::O_WRONLY | libc::O_CLOEXEC,
                ))?
            };
            let route = socket(libc::NETLINK_ROUTE)?;
            let generic = socket(libc::NETLINK_GENERIC)?;
            Ok((
                Self {
                    descriptor,
                    route,
                    generic,
                },
                forward,
            ))
        })();
        let restored = unsafe {
            libc::setns(original.as_raw_fd() as i32, libc::CLONE_NEWNET)
        };
        if restored != 0 {
            return Err(Error::last_os_error());
        }
        original.close().await?;
        let (namespace, forward) = opened?;
        let written = builtins::pipe::pwrite(
            FORWARD_ENABLED,
            forward.as_raw_fd(),
            0,
            FORWARD_ENABLED.len() as u64,
            false,
        )
        .await;
        let closed = forward.close().await;
        written?;
        closed?;
        Ok(namespace)
    }

    pub(super) async fn route(
        &self,
        kind: u16,
        flags: u16,
        body: &[u8],
    ) -> Result<Vec<(u16, Vec<u8>)>> {
        exchange_on(self.route.as_raw_fd(), kind, flags, body).await
    }

    pub(super) async fn generic(
        &self,
        kind: u16,
        flags: u16,
        body: &[u8],
    ) -> Result<Vec<(u16, Vec<u8>)>> {
        exchange_on(self.generic.as_raw_fd(), kind, flags, body).await
    }

    pub(super) async fn close(self) -> Result<()> {
        let route = self.route.close().await;
        let generic = self.generic.close().await;
        let descriptor = self.descriptor.close().await;
        route.and(generic).and(descriptor)
    }
}

// SAFETY: A successful native bootstrap descriptor transfers exactly once.
unsafe fn owned(fd: i32) -> Result<OwnedFd> {
    if fd < 0 {
        Err(Error::last_os_error())
    } else {
        unsafe { FromRawFd::from_raw_fd(fd as _) }
    }
}
