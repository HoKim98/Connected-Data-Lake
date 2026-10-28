//! The eDMA owner reads the callback port allocated by Windows.

use core::{
    pin::Pin,
    task::{Context, Poll},
};
use wasm_direct_core::{
    edma::link::LinkGuard,
    error::Error,
    result::Result,
    runtime::{self, WorkHandle, WorkId, WorkModule},
};
use windows_sys::Win32::Networking::WinSock::{
    SOCKADDR_IN, WSAGetLastError, getsockname,
};

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
#[wasm_direct_core::wasm_direct_interface(export = true)]
pub trait CallbackListener {
    /// # Safety
    ///
    /// The bound socket handle remains alive through completion.
    async unsafe fn local_port(&self, socket: *const usize) -> Result<u16>;
}

#[derive(Default)]
struct Driver {
    link: Option<LinkGuard<dyn CallbackListenerModule>>,
}

impl WorkModule for Driver {
    fn start(&mut self, id: WorkId) -> Result<()> {
        self.link = Some(unsafe { __link_runtime(id, self)? });
        Ok(())
    }
}

impl WorkHandle for Driver {}

impl Future for Driver {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

impl CallbackListener for Driver {
    async unsafe fn local_port(&self, socket: *const usize) -> Result<u16> {
        let mut address = SOCKADDR_IN::default();
        let mut length = size_of_val(&address) as i32;
        // SAFETY: The eDMA caller retains the bound IPv4 socket until this
        // operation completes. The complete address buffer stays in scope.
        if unsafe {
            getsockname(*socket, (&raw mut address).cast(), &mut length)
        } != 0
        {
            return Err(Error::from_raw_os_error(unsafe {
                WSAGetLastError()
            }));
        }
        Ok(u16::from_be(address.sin_port))
    }
}

pub(super) async fn port(socket: usize) -> Result<u16> {
    runtime::spawn_local_module(Driver::default())?;
    unsafe { local_port(&raw const socket) }.await
}
