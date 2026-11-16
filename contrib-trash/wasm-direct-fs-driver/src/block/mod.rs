//! Native block frontends retain the core submission/completion transport.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

use alloc::vec::Vec;
use core::time::Duration;
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::{ErrorKind, bail},
    path::PathBuf,
    result::Result,
};
use wasm_direct_fs_websocket::host::Connection;

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라. 마운트 드라이버는
// NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다."
pub async fn run(
    runtime: RuntimeBuilder,
    root: &str,
    mountpoint: &str,
    control: &str,
    read_only: bool,
    connections: Vec<Connection>,
    owner: Option<u32>,
) -> Result<()> {
    #[cfg(not(windows))]
    let _ = owner;
    let namespace = connections
        .first()
        .and_then(|connection| connection.namespace.clone())
        .ok_or(ErrorKind::InvalidInput)?;
    namespace.validate()?;
    for connection in &connections {
        connection.validate()?;
        if connection.namespace.as_ref() != Some(&namespace) {
            bail!(InvalidInput, "NVMe queues name different namespaces");
        }
    }
    cfg_select! {
        target_os = "linux" => {
            linux::run(
                runtime,
                root,
                mountpoint,
                control,
                read_only,
                connections,
                namespace,
            )
            .await
        }
        windows => {
            windows::run(
                runtime,
                root,
                mountpoint,
                control,
                read_only,
                connections,
                namespace,
                owner,
            )
            .await
        }
        target_os = "macos" => {{
            let _ = (runtime, root, mountpoint, control, read_only, connections);
            bail!(Unsupported, "macOS NVMe mount frontend")
        }}
    }
}

pub(crate) async fn stopped(control: &str) -> Result<()> {
    let path = PathBuf::try_from(control)?;
    loop {
        match builtins::fs::statx(&path).await {
            Ok(_) => return Ok(()),
            Err(error) if *error.kind() == ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        builtins::time::sleep(Duration::from_millis(50)).await?;
    }
}
