//! MSIX activations attach to the resident before loading its configuration.
//!
//! 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
//! 환경에서는 트레이 아이콘을 가져야 한다."

mod consts;

use alloc::string::ToString;
use core::net::SocketAddr;
use serde::Deserialize;
use wasm_direct_core::{error::ErrorKind, result::Result};
use wasm_direct_http::HttpClient;
use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;

#[derive(Deserialize)]
struct Resident {
    controller: bool,
}

pub async fn running(address: SocketAddr) -> Result<bool> {
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
    // 환경에서는 트레이 아이콘을 가져야 한다."
    // The tray identifies its owner while the HTTP listener is starting.
    if !unsafe { FindWindowW(consts::WINDOW_CLASS, core::ptr::null()) }.is_null()
    {
        return Ok(true);
    }
    let mut client = match HttpClient::connect(address).await {
        Ok(client) => client,
        // 교시: "로컬엔 반드시 컨트롤러가 설치되어야 한다."
        // The first resident has no listener to answer this lookup. The
        // daemon owns the listening socket when it starts.
        Err(_) => return Ok(false),
    };
    let answer: Result<bool> = async {
        let host = address.to_string();
        let mut request = client.get(consts::INFO);
        request.header(consts::HOST, &host)?;
        let mut response = request.send().await?.response().await?;
        if response.status() != consts::OK {
            return Err(ErrorKind::InvalidData.into());
        }
        let resident: Resident =
            serde_json::from_slice(&response.body().await?)?;
        if !resident.controller {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(true)
    }
    .await;
    let closed = client.close().await;
    let running = answer?;
    closed?;
    Ok(running)
}
