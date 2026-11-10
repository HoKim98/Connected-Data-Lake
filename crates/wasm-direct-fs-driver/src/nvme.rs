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
    // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서 로그
    // 파일은 하나 뿐이다."
    #[cfg(target_os = "linux")]
    #[arg(long, env = consts::ENV_CONTROLLER)]
    controller: Option<core::net::SocketAddr>,
    // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로 제거되도록
    // 하라."
    #[arg(long, env = consts::ENV_OWNER)]
    owner: Option<u32>,
}

// 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서 로그 파일은
// 하나 뿐이다."
cfg_select! {
    windows => {
        fn main() -> std::process::ExitCode {
            let options = Options::parse();
            let runtime = options.runtime.clone();
            let execution = runtime.clone();
            let result =
                wasm_direct_fs_driver::network::Network::open().and_then(|_network| {
                    options.runtime.try_block_on(async move {
                        let path = wasm_direct_core::path::PathBuf::try_from(
                            options.remote_config.as_str(),
                        )?;
                        let bytes = wasm_direct_core::fs::read(&path).await?;
                        let connections: Vec<Connection> =
                            serde_json::from_slice(&bytes)?;
                        wasm_direct_fs_driver::block::run(
                            execution,
                            &options.root,
                            &options.mountpoint,
                            &options.control,
                            options.read_only,
                            connections,
                            options.owner,
                        )
                        .await
                    })
                });
            wasm_direct_fs_driver::finish(runtime, result)
        }
    }
    _ => {
        fn main() -> Result<()> {
            let options = Options::parse();
            let runtime = options.runtime.clone();
            #[cfg(target_os = "linux")]
            let diagnostics = options.controller;
            options.runtime.try_block_on(async move {
                let result = async {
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
                }
                .await;
                #[cfg(target_os = "linux")]
                if let Err(error) = &result
                    && let Some(address) = diagnostics
                {
                    let _ = report(address, error).await;
                }
                result
            })
        }
    }
}

// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
#[cfg(target_os = "linux")]
async fn report(
    address: core::net::SocketAddr,
    error: &wasm_direct_core::error::Error,
) -> Result<()> {
    let mut client = wasm_direct_http::HttpClient::connect(address).await?;
    let result = async {
        let mut request = client.post(consts::DIAGNOSTIC_PATH);
        request.header(consts::HEADER_HOST, &address.to_string())?;
        request.header(consts::HEADER_CONTENT_TYPE, consts::CONTENT_TYPE)?;
        let body = serde_json::to_vec(&serde_json::json!({
            "level":"error", "message":alloc::format!("NVMe mount: {error:?}")
        }))?;
        let response = request.body(&body).await?.response().await?;
        let _ = response.body().await?;
        Ok::<_, wasm_direct_core::error::Error>(())
    }
    .await;
    let closed = client.close().await;
    result.and(closed)
}
