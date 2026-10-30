//! The local listener selects one resident before configuration is loaded.

use core::{net::SocketAddr, time::Duration};
use wasm_direct_core::{
    builtins, error::ErrorKind, fd::OwnedFd, result::Result,
};

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
// The bound socket remains owned through startup and HTTP service.
// Concurrent activations observe its address before any log or tray exists.
pub async fn bind(address: SocketAddr) -> Result<Option<OwnedFd>> {
    loop {
        match builtins::socket::bind_tcp(address).await {
            Ok(socket) => return Ok(Some(socket)),
            Err(error) if *error.kind() == ErrorKind::AlreadyExists => {
                // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
                // A listening resident owns activation. A released Windows
                // endpoint can retain its address while its TCP lifetime
                // ends; this activation keeps its eDMA task until it binds.
                match builtins::socket::connect_tcp(address).await {
                    Ok(socket) => {
                        socket.close().await?;
                        return Ok(None);
                    }
                    Err(error)
                        if *error.kind() == ErrorKind::ConnectionRefused =>
                    {
                        builtins::time::sleep(Duration::from_millis(
                            super::consts::ACTIVATION_POLL_MILLISECONDS,
                        ))
                        .await?;
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
}
