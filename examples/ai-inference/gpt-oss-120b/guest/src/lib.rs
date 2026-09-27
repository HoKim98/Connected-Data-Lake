//! GPT-OSS-120B decoding as one PolyASM guest, served over HTTP.
//!
//! The guest publishes one route. `#[offload]` writes the manifest
//! `wasm-direct gateway` selects on — `POST` on
//! `^/v1/chat/completions/?$` over `L7/http` — and [`handle`] answers every
//! request that manifest selects: it reads the body, parses it through
//! `wasm_direct_service_ai_inference_protocol::request::Chat`, drives the
//! decoder this container holds, and answers either one whole
//! `chat.completion` through `response::Completion` or the server-sent event
//! stream through `stream::{Chunk, Delta}`, one event per generated token.
//! Every failure answers as a value through `error::Error`.
//!
//! The decoder is [`decoder`]: grouped-query attention with learned per-head
//! sinks and alternating sliding windows, YaRN-scaled rotary position
//! encoding, RMS normalization, and a 128-expert mixture whose four active
//! experts run a clamped gated activation over MXFP4 weights. Every
//! elementary kernel comes from `wasm_direct_core::math`.
//!
//! Every stored matrix that decoder multiplies by — every projection, the
//! head, and every query head against every cached key — enters
//! [`contraction::contracted`]. With `request-npu`, the actual matrix kernel
//! is a value-level callable marked by `polyasm::property::marker`.
//! The compiler retains its identity and request in the function record.
//! Host placement proves the record independently. The optional
//! `offload-proof` build marks a four-column scalar tile using a compiler
//! `Always` check.
//!
//! The full decoder checkpoint stays borrowed. [`checkpoint::hold`] installs
//! fully bound tensors and vocabulary once. The optional projection fixture
//! reads a bounded published tensor directly from the safetensors shards.

#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;

pub mod checkpoint;
pub mod config;
pub mod consts;
pub mod contraction;
pub mod decoder;
pub mod engine;
pub mod model;
pub mod placement;
#[cfg(feature = "projection-fixture")]
pub mod projection;
pub mod tokenizer;

/// Record-ABI entry for VM execution of the same marked tile callable.
///
/// The machine runner enters `bf16_tile_8x16` by its record number with R0,
/// R1 and R2 bound to input, output and weight windows. This root retains the
/// callable and its request in an image without an HTTP Work manifest.
///
/// # Safety
///
/// The three pointers cover disjoint 16-element input, eight-element output
/// and 128-element weight ranges for the duration of the call.
#[cfg(feature = "machine-fixture")]
#[unsafe(no_mangle)]
pub unsafe fn polyasm_entry(
    input: *const f32,
    output: *mut f32,
    weights: *const u32,
) {
    use polyasm::property::{Accelerator, arch, bf16_tile_8x16, marker};
    let tile = marker::<Accelerator, arch::Npu, _>(bf16_tile_8x16);
    unsafe { tile(input, output, weights) };
}

use alloc::{string::String, vec::Vec};
use consts::*;
use core::fmt::Write;
#[cfg(all(feature = "export", not(feature = "projection-fixture")))]
use wasm_direct_core::export;
use wasm_direct_core::{
    builtins::clock, error::ErrorKind, math::consts::*, result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse};
#[cfg(all(feature = "export", not(feature = "projection-fixture")))]
use wasm_direct_http::{LazyHttpHandle, offload};
use wasm_direct_service_ai_inference_protocol::{
    error::Error,
    request::Chat,
    response::Completion,
    stream::{Chunk, Delta},
};

/// Answers one refusal as the status code and the JSON error body the client
/// receives.
async fn failure(
    handle: HttpHandle,
    status: u16,
    message: &str,
    kind: &str,
) -> Result<HttpResponse> {
    let mut body = String::new();
    Error {
        message,
        kind,
        parameter: None,
        code: None,
    }
    .write_json(&mut body)
    .map_err(|_| ErrorKind::OutOfMemory)?;
    let mut response = handle.response(status).await?;
    response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
    response.body(body.as_bytes()).await
}

/// The one record `wasm-direct gateway` enters for every request this
/// container's manifest selects.
#[cfg_attr(
    all(feature = "export", not(feature = "projection-fixture")),
    offload(
        route = r"^/v1/chat/completions/?$",
        method = "POST",
        protocol = "L7/http"
    )
)]
pub async fn handle(mut handle: HttpHandle) -> Result<HttpResponse> {
    let bytes = handle.body().await?;
    if bytes.len() > REQUEST_BYTES {
        return failure(handle, TOO_LARGE, SIZE_ERROR, INVALID_REQUEST).await;
    }
    let Some(request) = core::str::from_utf8(&bytes)
        .ok()
        .and_then(Chat::<MESSAGES>::parse)
    else {
        return failure(handle, BAD_REQUEST, REQUEST_ERROR, INVALID_REQUEST)
            .await;
    };
    if !request.model.is(MODEL) {
        return failure(handle, NOT_FOUND, MODEL_ERROR, MODEL_NOT_FOUND).await;
    }
    if request
        .max_tokens
        .is_some_and(|limit| limit > GENERATION_CAPACITY)
    {
        return failure(handle, BAD_REQUEST, LIMIT_ERROR, INVALID_REQUEST)
            .await;
    }
    if let Err(refusal) = placement::require_rngd() {
        return failure(
            handle,
            refusal.status(),
            refusal.message(),
            refusal.kind(),
        )
        .await;
    }
    if let Err(refusal) = checkpoint::ensure_loaded().await {
        return failure(
            handle,
            refusal.status(),
            refusal.message(),
            refusal.kind(),
        )
        .await;
    }
    let created = u64::try_from(clock::wall_clock_now().await?.as_second())
        .map_err(|_| ErrorKind::InvalidData)?;
    let output = match engine::infer_streamed(&request, created).await {
        Ok(output) => output,
        Err(refusal) => {
            return failure(
                handle,
                refusal.status(),
                refusal.message(),
                refusal.kind(),
            )
            .await;
        }
    };
    let mut random = [U32_ZERO as u8; ID_BYTES];
    clock::fill_random(&mut random).await?;
    let mut id = String::from(ID_PREFIX);
    for byte in random {
        write!(&mut id, "{byte:02x}").map_err(|_| ErrorKind::OutOfMemory)?;
    }
    if request.stream == Some(true) {
        let mut events = Vec::new();
        let mut deltas = Vec::new();
        deltas.push(Delta::Role);
        for delta in &output.deltas {
            deltas.push(Delta::Content(delta));
        }
        deltas.push(Delta::Finish(output.finish));
        for delta in deltas {
            let mut event = String::new();
            Chunk {
                id: &id,
                created,
                model: MODEL,
                delta,
            }
            .write_event(&mut event)
            .map_err(|_| ErrorKind::OutOfMemory)?;
            events.push(Ok(event.into_bytes()));
        }
        events.push(Ok(
            wasm_direct_service_ai_inference_protocol::consts::SSE_DONE
                .as_bytes()
                .to_vec(),
        ));
        let mut response = handle.ok().await?;
        response.append_header(HEADER_CONTENT_TYPE, CONTENT_STREAM);
        return response
            .send_stream(wasm_direct_core::futures::stream::iter(events))
            .await;
    }
    let mut body = String::new();
    Completion {
        id: &id,
        created,
        model: MODEL,
        content: &output.content,
        finish: output.finish,
        prompt_tokens: output.prompt_tokens,
        completion_tokens: output.completion_tokens,
    }
    .write_json(&mut body)
    .map_err(|_| ErrorKind::OutOfMemory)?;
    let mut response = handle.ok().await?;
    response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
    response.body(body.as_bytes()).await
}
