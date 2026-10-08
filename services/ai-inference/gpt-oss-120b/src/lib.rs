//! HTTP service for the GPT-OSS-120B PolyASM decoder.
//!
//! The route enters
//! `wasm_direct_example_ai_inference_gpt_oss_120b_guest::handle`. The decoder
//! reads the checkpoint and evaluates each matrix product in source
//! accumulation order.

#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

#[cfg(feature = "export")]
use wasm_direct_core::export;
use wasm_direct_core::result::Result;
use wasm_direct_http::{HttpHandle, HttpResponse};
#[cfg(feature = "export")]
use wasm_direct_http::{LazyHttpHandle, offload};

/// Serves OpenAI chat-completions requests with the checkpoint-backed decoder.
#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/v1/chat/completions/?$",
        method = "POST",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    wasm_direct_example_ai_inference_gpt_oss_120b_guest::handle(handle).await
}
