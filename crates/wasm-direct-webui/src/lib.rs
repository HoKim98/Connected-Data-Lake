//! PolyASM32 guest handler, served exclusively by wasm-direct gateway.
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

#[cfg(all(target_abi = "polyasm", not(target_pointer_width = "32")))]
compile_error!("wasm-direct-webui requires the polyasm32 guest target");

mod api;
mod assets;
mod config;
mod consts;
mod controllers;
mod downloads;
mod stream;
// 교시: "Windows 설치의 경우, Winget 으로 패키징하라."
#[cfg(feature = "winget")]
mod winget;

use wasm_direct_core::{export, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

#[offload(
    route = r"^/(?:api/[^?]*|assets/[^/?]+|install/[^/?]+|downloads/(?:blobs/)?[^/?]+|winget/[^?]+|(?:dashboards|resources|topology|devices|filesystems|channels|response-system)(?:/[^?]*)?|(?:settings|desktop)/?|auth/callback|healthz)?$",
    arch = "CPU",
    protocol = "L7/http"
)]
pub async fn handle(request: HttpHandle) -> Result<HttpResponse> {
    api::handle(request).await
}
