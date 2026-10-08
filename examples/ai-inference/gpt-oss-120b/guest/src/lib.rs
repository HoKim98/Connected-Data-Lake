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
//! The decoder is [`model`], `transformers`' `GptOssForCausalLM` in its own
//! structure: grouped-query attention with learned per-head sinks and
//! alternating sliding windows, YaRN-scaled rotary position encoding, RMS
//! normalization, and an expert mixture whose active experts run a clamped
//! gated activation over MXFP4 weights, one `wasm_direct_core::math::op`
//! call per reference operator. The geometry comes from `config.json`.
//!
//! [`checkpoint::ensure_loaded`] places the published tensors once; every
//! request borrows them afterwards.

#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![feature(core_float_math)]
#![no_std]

extern crate alloc;

pub mod checkpoint;
pub mod config;
pub mod consts;
pub mod engine;
pub mod harmony;
pub mod model;
pub mod tokenizer;

use alloc::string::String;
use alloc::vec::Vec;
use consts::*;
use core::fmt::Write;
#[cfg(feature = "export")]
use wasm_direct_core::export;
use wasm_direct_core::{
    builtins::clock, error::ErrorKind, math::consts::*, result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse};
#[cfg(feature = "export")]
use wasm_direct_http::{LazyHttpHandle, offload};
use wasm_direct_service_ai_inference_protocol::{
    error::Error,
    request::Chat,
    response::Completion,
    stream::{Chunk, Delta},
};

/// Answers one rejection as the status code and the JSON error body the client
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
    feature = "export",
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
        .and_then(Chat::<MESSAGES>::parse_gpt_oss)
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
    if request.max_tokens == Some(0) {
        let created = u64::try_from(clock::wall_clock_now().await?.as_second())
            .map_err(|_| ErrorKind::InvalidData)?;
        let mut body = String::new();
        Completion {
            id: "chatcmpl-control",
            created,
            model: MODEL,
            content: "",
            finish: wasm_direct_service_ai_inference_protocol::response::Finish::Length,
            prompt_tokens: 0,
            completion_tokens: 0,
        }
        .write_json(&mut body)
        .map_err(|_| ErrorKind::OutOfMemory)?;
        let mut response = handle.ok().await?;
        response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
        response.append_header("X-Polytime-Control", "no-decoder");
        return response.body(body.as_bytes()).await;
    }
    if let Err(rejection) = checkpoint::ensure_loaded().await {
        return failure(
            handle,
            rejection.status(),
            rejection.message(),
            rejection.kind(),
        )
        .await;
    }
    let created = u64::try_from(clock::wall_clock_now().await?.as_second())
        .map_err(|_| ErrorKind::InvalidData)?;
    let output = match engine::infer(&request, created) {
        Ok(output) => output,
        Err(rejection) => {
            if rejection == engine::Rejection::UnencodablePrompt {
                let tokenizer =
                    checkpoint::held().map(|placement| &placement.tokenizer);
                if let (Ok(prompt), Some(tokenizer)) =
                    (engine::conversation(&request, created), tokenizer)
                {
                    let detail = tokenizer.first_unencodable(&prompt);
                    let message = match detail {
                        Some((offset, fragment)) => alloc::format!(
                            "The vocabulary rejected prompt byte {offset}: {fragment:?}."
                        ),
                        None => alloc::format!(
                            "The prompt encoding stopped after scanning {} bytes.",
                            prompt.len()
                        ),
                    };
                    return failure(
                        handle,
                        BAD_REQUEST,
                        &message,
                        INVALID_REQUEST,
                    )
                    .await;
                }
            }
            return failure(
                handle,
                rejection.status(),
                rejection.message(),
                rejection.kind(),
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
    let tokenizer = checkpoint::held()
        .map(|placement| &placement.tokenizer)
        .ok_or(ErrorKind::InvalidData)?;
    let reasoning_deltas = tokenizer
        .channel_deltas(&output.token_ids, b"analysis")
        .ok_or(ErrorKind::InvalidData)?;
    if request.stream == Some(true) {
        let mut events = Vec::new();
        let mut deltas = Vec::new();
        deltas.push(Delta::Role);
        for (content, reasoning) in output.deltas.iter().zip(&reasoning_deltas)
        {
            if !reasoning.is_empty() {
                deltas.push(Delta::Reasoning(reasoning));
            }
            if !content.is_empty() {
                deltas.push(Delta::Content(content));
            }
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
    let reasoning = reasoning_deltas.concat();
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
    .write_json_with_reasoning(
        &mut body,
        request
            .return_token_ids
            .then_some(output.token_ids.as_slice()),
        request
            .return_token_ids
            .then_some(output.prompt_token_ids.as_slice()),
        Some(output.cached_prompt_tokens),
        Some(&reasoning),
        request.logprobs.then_some(output.samples.as_slice()),
        |token| checkpoint::held()?.tokenizer.piece_bytes(token),
    )
    .map_err(|_| ErrorKind::OutOfMemory)?;
    let mut response = handle.ok().await?;
    response.append_header(HEADER_CONTENT_TYPE, CONTENT_JSON);
    response.body(body.as_bytes()).await
}
