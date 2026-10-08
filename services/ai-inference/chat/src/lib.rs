//! OpenAI-compatible text-chat guest backed by the shared Qwen3 decoder.
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;
pub mod consts;
pub mod engine;
mod model;

use alloc::{string::String, vec::Vec};
use consts::*;
use dynmodel::consts::QWEN_GENERATION_CAPACITY;
use core::fmt::Write;
use wasm_direct_core::{
    builtins::clock, error::ErrorKind, export, math::consts::*, result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};
use wasm_direct_service_ai_inference_protocol::{
    error::Error,
    request::Chat,
    response::Completion,
    stream::{Chunk, Delta},
};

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

#[offload(
    route = r"^/v1/chat/completions/?$",
    method = "POST",
    protocol = "L7/http"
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
        return failure(handle, NOT_FOUND, MODEL_ERROR, INVALID_REQUEST).await;
    }
    if request.messages.iter().flatten().any(|message| {
        message.role == wasm_direct_service_ai_inference_protocol::request::Role::Developer
    }) {
        return failure(handle, BAD_REQUEST, REQUEST_ERROR, INVALID_REQUEST).await;
    }
    if request
        .max_tokens
        .is_some_and(|limit| limit > QWEN_GENERATION_CAPACITY)
    {
        return failure(handle, BAD_REQUEST, LIMIT_ERROR, INVALID_REQUEST)
            .await;
    }
    let directory = wasm_direct_core::path::PathBuf::try_from(
        MODEL_DIRECTORY.unwrap_or(DEFAULT_MODEL_DIRECTORY),
    )?;
    let output = match engine::infer(&request, &directory).await {
        Ok(output) => output,
        Err(_error) => {
            #[cfg(feature = "tracing")]
            tracing::error!(error = %_error, "Chat inference failed");
            return failure(
                handle,
                INTERNAL_ERROR,
                INFERENCE_ERROR,
                SERVER_ERROR,
            )
            .await;
        }
    };
    let created = u64::try_from(clock::wall_clock_now().await?.as_second())
        .map_err(|_| ErrorKind::InvalidData)?;
    let mut random = [U32_ZERO as u8; ID_BYTES];
    clock::fill_random(&mut random).await?;
    let mut id = String::from(ID_PREFIX);
    for byte in random {
        write!(&mut id, "{byte:02x}").map_err(|_| ErrorKind::OutOfMemory)?;
    }
    if request.stream == Some(true) {
        let mut events = Vec::new();
        for delta in [
            Delta::Role,
            Delta::Content(&output.content),
            Delta::Finish(output.finish),
        ] {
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
