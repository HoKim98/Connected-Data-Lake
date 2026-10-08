//! Echoes every WebSocket frame back to its sender.
#![feature(type_alias_impl_trait)]
#![no_std]

use core::pin::Pin;

use wasm_direct_core::{export, futures::StreamExt, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

/// Upgrades the request to a WebSocket and echoes its frames.
#[cfg_attr(
    target_family = "wasm",
    offload(
        route = r"^/scenario/hello/ws/wasm?$",
        method = "GET",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
#[cfg_attr(
    not(target_family = "wasm"),
    offload(
        route = r"^/scenario/hello/ws/native?$",
        method = "GET",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    // upgrade
    let mut ws = handle.upgrade_ws().await?;

    // receive incoming frames
    let (mut stream, sender) = ws.split();

    // handle
    // SAFETY: pin-project
    let mut pin_stream = unsafe { Pin::new_unchecked(&mut stream) };
    while let Some(header) = pin_stream.next().await {
        sender.send(header).await?;
    }

    // close
    drop(stream);
    ws.close().await
}
