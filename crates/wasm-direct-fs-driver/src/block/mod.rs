//! Native block frontends retain the core submission/completion transport.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use alloc::format;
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
    #[cfg(target_os = "linux")]
    return linux::run(
        runtime,
        root,
        mountpoint,
        control,
        read_only,
        connections,
        namespace,
    )
    .await;
    #[cfg(windows)]
    return windows::run(
        runtime,
        root,
        mountpoint,
        control,
        read_only,
        connections,
        namespace,
        owner,
    )
    .await;
    #[cfg(target_os = "macos")]
    {
        let _ = (runtime, root, mountpoint, control, read_only, connections);
        bail!(Unsupported, "macOS NVMe mount frontend");
    }
}

async fn stopped(control: &str) -> Result<()> {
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

#[cfg(target_os = "linux")]
async fn command(root: &str, program: &str, args: &[&str]) -> Result<()> {
    let stdout = format!("{root}/nvme-helper.out");
    let stderr = format!("{root}/nvme-helper.err");
    let process =
        builtins::process::spawn(program, args, root, &stdout, &stderr).await?;
    let result = loop {
        let status = builtins::process::status(process).await?;
        if status != -1 {
            break status;
        }
        builtins::time::sleep(Duration::from_millis(10)).await?;
    };
    builtins::process::release(process).await?;
    if result != 0 {
        bail!(Other, "NVMe helper {program} exited with {result}");
    }
    Ok(())
}
