// 교시: "마운트를 했더니 터미널 창이 켜지는 형편없는 일이 없도록 하라."
#![cfg_attr(windows, windows_subsystem = "windows")]

extern crate alloc;

use alloc::{string::String, vec::Vec};
use clap::Parser;
use wasm_direct_core::{RuntimeBuilder, result::Result};
use wasm_direct_fs_websocket::host::Connection;

mod consts;

#[derive(Parser)]
struct Options {
    #[command(flatten)]
    runtime: RuntimeBuilder,
    #[arg(long, env = consts::ENV_ROOT)]
    root: String,
    #[arg(long, env = consts::ENV_MOUNTPOINT)]
    mountpoint: String,
    #[arg(long, env = consts::ENV_READ_ONLY)]
    read_only: bool,
    #[arg(long, env = consts::ENV_CONTROL)]
    control: String,
    #[arg(long, env = consts::ENV_REMOTE_CONFIG)]
    remote_config: String,
    // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로 제거되도록
    // 하라."
    #[arg(long, env = consts::ENV_OWNER)]
    owner: Option<u32>,
}

fn main() -> Result<()> {
    #[cfg(windows)]
    let _network = wasm_direct_fs_driver::network::Network::open()?;
    let options = Options::parse();
    let runtime = options.runtime.clone();
    options.runtime.try_block_on(async move {
        let path = wasm_direct_core::path::PathBuf::try_from(
            options.remote_config.as_str(),
        )?;
        let bytes = wasm_direct_core::fs::read(&path).await?;
        let connections: Vec<Connection> = serde_json::from_slice(&bytes)?;
        wasm_direct_fs_driver::block::run(
            runtime,
            &options.root,
            &options.mountpoint,
            &options.control,
            options.read_only,
            connections,
            options.owner,
        )
        .await
    })
}
