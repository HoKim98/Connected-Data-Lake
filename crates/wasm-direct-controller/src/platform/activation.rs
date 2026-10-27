//! The local listener selects one resident before configuration is loaded.

use core::net::SocketAddr;
use wasm_direct_core::{
    builtins, error::ErrorKind, fd::OwnedFd, result::Result,
};

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
// The bound socket remains owned through startup and HTTP service.
// Concurrent activations observe its address before any log or tray exists.
pub async fn bind(address: SocketAddr) -> Result<Option<OwnedFd>> {
    match builtins::socket::bind_tcp(address).await {
        Ok(socket) => Ok(Some(socket)),
        Err(error) if *error.kind() == ErrorKind::AlreadyExists => Ok(None),
        Err(error) => Err(error),
    }
}
