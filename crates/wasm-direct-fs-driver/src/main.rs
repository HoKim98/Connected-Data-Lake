// 교시: "마운트를 했더니 터미널 창이 켜지는 형편없는 일이 없도록 하라."
#![cfg_attr(windows, windows_subsystem = "windows")]

use clap::Parser;
use wasm_direct_core::{RuntimeBuilder, result::Result};
use wasm_direct_fs_driver::{filesystem::Filesystem, platform};
use wasm_direct_fs_websocket::host::Connection;

mod consts;

#[derive(Parser)]
struct Options {
    #[command(flatten)]
    runtime: RuntimeBuilder,
    #[arg(long, env = consts::ENV_ROOT, required_unless_present = "unmount")]
    root: Option<String>,
    #[arg(long, env = consts::ENV_MOUNTPOINT, required_unless_present = "unmount")]
    mountpoint: Option<String>,
    // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든
    // 언마운트가능한 상태로 하라."
    #[arg(long, env = consts::ENV_UNMOUNT, conflicts_with_all = ["root", "mountpoint", "remote_config"])]
    unmount: Option<String>,
    // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로 제거되도록
    // 하라."
    #[arg(long, env = consts::ENV_OWNER)]
    owner: Option<u32>,
    #[arg(long, env = consts::ENV_READ_ONLY)]
    read_only: bool,
    /// Controller-owned stop file for this mount.
    #[arg(long, env = consts::ENV_CONTROL)]
    control: Option<String>,
    /// Filesystem queue connections exported by the local controller.
    #[arg(long, env = consts::ENV_REMOTE_CONFIG, required_unless_present = "unmount")]
    remote_config: Option<String>,
}

// 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서 로그 파일은
// 하나 뿐이다."
cfg_select! {
    windows => {
        fn main() -> std::process::ExitCode {
            let options = Options::parse();
            let runtime = options.runtime.clone();
            let result = wasm_direct_fs_driver::network::Network::open()
                .and_then(|_network| run(options));
            wasm_direct_fs_driver::finish(runtime, result)
        }
    }
    _ => {
        fn main() -> Result<()> {
            let options = Options::parse();
            let root = options.root.clone();
            let runtime = options.runtime.clone();
            let result = run(options);
            // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
            if let (Some(root), Err(error)) = (root, &result) {
                let path = format!("{root}/{}", consts::ERROR_FILE);
                let message = format!("{error:?}\n");
                let _ = runtime.try_block_on(async {
                    let file = wasm_direct_core::fs::File::open(
                        &wasm_direct_core::path::PathBuf::try_from(path.as_str())?,
                        wasm_direct_core::fs::FileOptions::default()
                            .create()
                            .write_only(),
                    )
                    .await?;
                    let written = file.write_all(message.into_bytes()).await;
                    file.close().await?;
                    written.map(|_| ())
                });
            }
            result
        }
    }
}

fn run(options: Options) -> Result<()> {
    #[cfg(windows)]
    if let Some(target) = &options.unmount {
        return platform::unmount(target);
    }
    // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
    // 허용하고, 예외는 없다."
    let connections: Vec<Connection> =
        options.runtime.clone().try_block_on(async {
            let path = wasm_direct_core::path::PathBuf::try_from(
                options.remote_config.as_deref().unwrap(),
            )?;
            let bytes = wasm_direct_core::fs::read(&path).await?;
            Ok(serde_json::from_slice(&bytes)?)
        })?;
    let filesystem =
        Filesystem::new(options.root.as_deref().unwrap(), options.read_only)?;
    platform::run(
        options.runtime,
        filesystem,
        options.mountpoint.as_deref().unwrap(),
        options.control.as_deref(),
        connections,
        options.owner,
    )
}
