//! Filesystem driver host shared by the Linux FUSE and Windows WinFsp
//! frontends.
extern crate alloc;

mod consts;
#[cfg(all(windows, feature = "platform"))]
mod lifetime;

#[cfg(feature = "platform")]
pub mod block;
pub mod filesystem;
#[cfg(windows)]
pub mod network;
#[cfg(feature = "platform")]
pub mod platform;
pub mod remote;
// 교시: "VPN 장치 아이콘에도 드라이브와 같은 조치를 한다."
#[cfg(all(windows, feature = "shell-icon"))]
pub mod shell_icon;

// 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서 로그 파일은
// 하나 뿐이다." The controller process owner receives this diagnostic.
#[cfg(windows)]
pub fn finish(
    runtime: wasm_direct_core::RuntimeBuilder,
    result: wasm_direct_core::result::Result<()>,
) -> std::process::ExitCode {
    use wasm_direct_core::fd::AsRawFd;

    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            let message = alloc::format!("{error:?}\n");
            let _ = runtime.try_block_on(async {
                wasm_direct_core::builtins::pipe::write(
                    message.as_bytes(),
                    consts::STDERR.as_raw_fd(),
                    message.len() as u64,
                    false,
                )
                .await
            });
            std::process::ExitCode::FAILURE
        }
    }
}
