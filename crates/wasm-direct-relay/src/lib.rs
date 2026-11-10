//! Token-scoped reverse tunnels in one gateway-owned PolyASM guest.
#![feature(type_alias_impl_trait)]
#![no_std]

// 교시: "host 는 절대로 사용할 수 없고, 1:1:1 관계만 허용한다고 했을텐데?"
#[cfg(not(target_abi = "polyasm"))]
compile_error!("wasm-direct-relay requires the PolyASM guest target");

extern crate alloc;
#[cfg(feature = "relay")]
extern crate std;

#[cfg(feature = "relay")]
mod config;
pub mod consts;
#[cfg(feature = "relay")]
mod owner;
#[cfg(feature = "relay")]
mod registry;
#[cfg(feature = "relay")]
mod request;
#[cfg(feature = "relay")]
mod tunnel;
#[cfg(feature = "relay")]
mod wire;

use wasm_direct_core::{export, result::Result};
use wasm_direct_http::{HttpHandle, LazyHttpHandle, offload};

// 교시: "crates/wasm-direct-relay 를 컨트롤러와 독립적인 단일 PolyASM
// guest로 구현한다. 모든 요청의 Authorization Bearer token과 key를
// 길이가 제한된 비어 있지 않은 값으로 취급하고 token별 key 공간을 분리한다."
#[offload(route = r"^/.*$", arch = "CPU", protocol = "L7/http")]
pub async fn handle(handle: HttpHandle) -> Result<()> {
    cfg_select! {
        feature = "relay" => {
            request::handle(handle).await
        }
        _ => {
            let _ = handle;
            core::future::pending().await
        }
    }
}

// 교시: "두 guest에 `service::owner() -> Result<()>` export를 구현하고
// HTTP export `rpc::http(u32)`를 유지한다."
#[cfg(feature = "relay")]
#[export(namespace = "service", name = "owner")]
pub async fn resident_owner() -> Result<()> {
    let config = config::Config::read().await?;
    owner::run(config).await
}

