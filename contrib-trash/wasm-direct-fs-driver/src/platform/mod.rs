#[cfg(any(target_os = "linux", target_os = "macos"))]
mod fuse;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::unmount;

use crate::filesystem::Filesystem;
use alloc::vec::Vec;
use wasm_direct_core::{RuntimeBuilder, result::Result};
use wasm_direct_fs_websocket::host::Connection;
cfg_select! {
    windows => {
        use wasm_direct_fs_websocket::host::Session;
    }
    unix => {
        use wasm_direct_fs_websocket::host::local::Session;
    }
}

pub fn run(
    runtime: RuntimeBuilder,
    filesystem: Filesystem,
    mountpoint: &str,
    control: Option<&str>,
    connections: Vec<Connection>,
    owner: Option<u32>,
) -> Result<()> {
    let worker = runtime.clone();
    runtime.try_block_on(async move {
        // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
        // 허용하고, 예외는 없다."
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The volume follows the resident that serves its queues.
        #[allow(unused_mut)]
        let (mut session, lifetime) = cfg_select! {
            windows => {{
                let lifetime = wasm_direct_core::builtins::pipe::pipe2(
                    crate::consts::LIFETIME_DEPTH,
                )
                .await?;
                let session = match Session::owned(
                    worker.clone(),
                    connections,
                    Some(lifetime.tx.detach()),
                )
                .await
                {
                    Ok(session) => session,
                    Err(error) => {
                        let _ = lifetime.rx.close().await;
                        let _ = lifetime.tx.close().await;
                        return Err(error);
                    }
                };
                (session, lifetime)
            }}
            unix => (Session::open(connections).await?, ()),
        };
        let filesystem = filesystem.with_remote(session.remote());
        // 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
        // FUSE and its SQ/CQ pairs progress on the same io-uring runtime.
        let result = cfg_select! {
            windows => {
                windows::run(
                    worker,
                    filesystem,
                    mountpoint,
                    control,
                    owner,
                    &lifetime.rx,
                )
                .await
            }
            unix => {{
                let _ = (owner, &lifetime);
                use core::pin::pin;
                use wasm_direct_core::futures::future::{Either, select};
                match select(
                    pin!(serve(worker, filesystem, mountpoint, control)),
                    pin!(session.run()),
                )
                .await
                {
                    Either::Left((result, _)) | Either::Right((result, _)) => {
                        result
                    }
                }
            }}
        };
        let closed = session.close().await;
        let closed = cfg_select! {
            windows => {
                closed
                    .and(lifetime.rx.close().await)
                    .and(lifetime.tx.close().await)
            }
            _ => closed,
        };
        result?;
        closed
    })
}

#[cfg(unix)]
async fn serve(
    runtime: RuntimeBuilder,
    filesystem: Filesystem,
    mountpoint: &str,
    control: Option<&str>,
) -> Result<()> {
    cfg_select! {
        target_os = "linux" => {{
            let _ = runtime;
            // 교시: "마운트 해제 등 관리는 모두 이 대시보드에서 할 수
            // 있어야 한다." STOP ends the driver, so the kernel answers
            // every waiting FUSE request.
            let Some(control) = control else {
                return linux::run(filesystem, mountpoint).await;
            };
            use core::pin::pin;
            use wasm_direct_core::futures::future::{Either, select};
            match select(
                pin!(linux::run(filesystem, mountpoint)),
                pin!(crate::block::stopped(control)),
            )
            .await
            {
                Either::Left((result, _)) | Either::Right((result, _)) => {
                    result
                }
            }
        }}
        target_os = "macos" => {{
            let _ = (runtime, control);
            macos::run(filesystem, mountpoint).await
        }}
        _ => {
            compile_error!("filesystem mounts require Windows, Linux, or macOS");
        }
    }
}
