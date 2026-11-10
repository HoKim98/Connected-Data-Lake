//! Expiring anonymous links served by a gateway-owned PolyASM guest.
#![feature(type_alias_impl_trait)]
#![no_std]

// 교시: "host 는 절대로 사용할 수 없고, 1:1:1 관계만 허용한다고 했을텐데?"
#[cfg(not(target_abi = "polyasm"))]
compile_error!("wasm-direct-kv requires the PolyASM guest target");

extern crate alloc;
#[cfg(feature = "links")]
extern crate std;

pub mod consts;

// 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
#[cfg(feature = "links")]
mod links;

use wasm_direct_core::{export, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

// 교시: "익명링크 백엔드로는 \"crates/wasm-direct-kv\" 를 polyasm guest 로
// 구현해 wasm-direct gateway 로 런타임에 인스턴스화해 사용하고"
#[offload(
    route = r"^/(?:v1/links(?:/[A-Za-z0-9_-]+)?|v1/kv/[A-Za-z0-9_-]+|healthz|[A-Za-z0-9_-]+)?$",
    arch = "CPU",
    protocol = "L7/http"
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    cfg_select! {
        feature = "links" => {
            links::handle(handle).await
        }
        _ => {
            let _ = handle;
            core::future::pending().await
        }
    }
}

// 교시: "두 guest에 `service::owner() -> Result<()>` export를 구현하고
// HTTP export `rpc::http(u32)`를 유지한다."
#[cfg(feature = "links")]
#[export(namespace = "service", name = "owner")]
pub async fn owner() -> Result<()> {
    links::owner().await
}
