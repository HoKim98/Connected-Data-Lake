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
#[cfg(windows)]
use wasm_direct_fs_websocket::host::Session;
#[cfg(unix)]
use wasm_direct_fs_websocket::host::local::Session;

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
        #[cfg(windows)]
        let session = Session::open(worker.clone(), connections).await?;
        #[cfg(unix)]
        let mut session = Session::open(connections).await?;
        let filesystem = filesystem.with_remote(session.remote());
        #[cfg(windows)]
        let result =
            windows::run(worker, filesystem, mountpoint, control, owner).await;
        // 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
        // FUSE and its SQ/CQ pairs progress on the same io-uring runtime.
        #[cfg(unix)]
        let result = {
            let _ = owner;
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
        };
        let closed = session.close().await;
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
    #[cfg(target_os = "linux")]
    {
        let _ = (runtime, control);
        linux::run(filesystem, mountpoint).await
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (runtime, control);
        macos::run(filesystem, mountpoint).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    compile_error!("filesystem mounts require Windows, Linux, or macOS");
}
