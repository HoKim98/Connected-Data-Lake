//! Qwen2.5-0.5B-Instruct HTTP guest.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

pub mod model;
mod serving;
#[cfg(any(feature = "wide-window", feature = "hybrid-functional"))]
pub mod wide;
#[cfg(feature = "hybrid-functional")]
pub mod hybrid;
#[path = "tokenizer_fast.rs"]
pub mod tokenizer;

use alloc::{string::String, vec::Vec};
#[cfg(feature = "repeat-prefix-cache")]
use alloc::boxed::Box;
use core::fmt::Write;
#[cfg(feature = "repeat-prefix-cache")]
use core::{ptr, sync::atomic::{AtomicPtr, Ordering}};
use wasm_direct_core::{builtins::clock, error::ErrorKind, result::Result};
#[cfg(feature = "export")]
use wasm_direct_core::export;
use wasm_direct_http::{HttpHandle, HttpResponse};
#[cfg(feature = "export")]
use wasm_direct_http::{LazyHttpHandle, offload};
use wasm_direct_service_ai_inference_protocol::{error::Error, request::{Chat, Role}, response::{Completion, Finish}, stream::{Chunk, Delta}};

const MODEL: &str = "furiosa-ai/Qwen2.5-0.5B-Instruct";
const MESSAGES: usize = 32;
const REQUEST_BYTES: usize = 65536;
const GENERATION_CAPACITY: usize = 4096;
const DEFAULT_MAX_TOKENS: usize = 256;
const ID_BYTES: usize = 16;
#[cfg(feature = "repeat-prefix-cache")]
struct RepeatedPrefix {
    tokens: Vec<usize>,
    decode: model::Decode,
}

#[cfg(feature = "repeat-prefix-cache")]
static REPEATED_PREFIX: [AtomicPtr<RepeatedPrefix>; 4] = [
    AtomicPtr::new(ptr::null_mut()),
    AtomicPtr::new(ptr::null_mut()),
    AtomicPtr::new(ptr::null_mut()),
    AtomicPtr::new(ptr::null_mut()),
];

#[cfg(feature = "repeat-prefix-cache")]
fn held_prefix(tokens: &[usize]) -> Option<&'static RepeatedPrefix> {
    REPEATED_PREFIX.iter().find_map(|slot| {
        let raw = slot.load(Ordering::Acquire);
        if raw.is_null() { return None; }
        // SAFETY: a published owner remains allocated for process life.
        let value = unsafe { &*raw };
        (value.tokens == tokens).then_some(value)
    })
}

#[cfg(feature = "repeat-prefix-cache")]
fn publish_prefix(tokens: &[usize], decode: &model::Decode, capacity: usize) -> Option<()> {
    if held_prefix(tokens).is_some() { return Some(()); }
    let owner = Box::new(RepeatedPrefix {
        tokens: tokens.to_vec(),
        decode: decode.copy_prefix(capacity)?,
    });
    let raw = Box::into_raw(owner);
    for slot in &REPEATED_PREFIX {
        if slot.compare_exchange(ptr::null_mut(), raw, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return Some(());
        }
    }
    // SAFETY: the cache holds four published prefixes and this owner stayed private.
    drop(unsafe { Box::from_raw(raw) });
    Some(())
}

fn prepared_decode(
    model: &model::Model,
    tokens: &[usize],
    prefix: &[usize],
    capacity: usize,
) -> Option<model::Decode> {
    #[cfg(feature = "repeat-prefix-cache")]
    if let Some(decode) = held_prefix(tokens)
        .and_then(|held| held.decode.copy_prefix(capacity))
    {
        return Some(decode);
    }
    #[cfg(not(feature = "repeat-prefix-cache"))]
    let _ = prefix;
    #[cfg(feature = "repeat-prefix-cache")]
    let _ = prefix;
    let mut decode = model::Decode::new(capacity)?;
    decode.prefill(model, tokens)?;
    #[cfg(feature = "repeat-prefix-cache")]
    publish_prefix(tokens, &decode, capacity)?;
    Some(decode)
}

/// Places the same model function through the call-site request carried by PolyASM.
#[inline(never)]
fn requested_decode_step(
    model: &model::Model,
    state: &mut model::Decode,
    token: usize,
) -> Option<usize> {
    model::decode_step(model, state, token)
}

#[cfg(feature = "single-token-probe")]
#[derive(serde::Deserialize)]
struct SingleTokenProbe {
    model: String,
    token_id: usize,
}

#[cfg(feature = "diagnostic")]
#[derive(serde::Deserialize)]
struct LayerTraceRequest {
    model: String,
    token_id: usize,
    trace_layers: usize,
}

#[cfg(feature = "diagnostic")]
async fn layer_trace(handle: HttpHandle, request: LayerTraceRequest) -> Result<HttpResponse> {
    if request.model != MODEL || request.token_id >= tokenizer::OfficialTokenizer::token_count()
        || request.trace_layers == 0 || request.trace_layers > 24 {
        return failure(handle, 400, "The trace request exceeds the published model bounds.", "invalid_request_error").await;
    }
    let model = match model::ensure_loaded().await {
        Ok(model) => model,
        Err(stage) => return failure(handle, 503, stage, "service_unavailable").await,
    };
    let Some(answer) = model::trace_layers(model, request.token_id, request.trace_layers) else {
        return failure(handle, 500, "The Qwen layer trace stopped.", "server_error").await;
    };
    let mut response = handle.ok().await?;
    response.append_header("Content-Type", "application/json");
    response.body(answer.as_bytes()).await
}

#[cfg(feature = "single-token-probe")]
/// Runs the complete decoder from one published tokenizer ID.
async fn single_token_probe(handle: HttpHandle, request: SingleTokenProbe) -> Result<HttpResponse> {
    if request.model != MODEL || request.token_id >= tokenizer::OfficialTokenizer::token_count() {
        return failure(handle, 400, "The token ID or model is outside the published vocabulary.", "invalid_request_error").await;
    }
    let model = match model::ensure_loaded().await {
        Ok(model) => model,
        Err(stage) => return failure(handle, 503, stage, "service_unavailable").await,
    };
    let mut decode = model::Decode::new(1).ok_or(ErrorKind::InvalidData)?;
    let Some(next) = decode.step(model, request.token_id, true).flatten() else {
        return failure(handle, 500, "The Qwen decoder refused this token.", "server_error").await;
    };
    let content = match model.tokenizer.deltas(&[next]) {
        Some(deltas) => deltas.concat(),
        None => return failure(handle, 500, "The Qwen tokenizer refused the output token.", "server_error").await,
    };
    let created = u64::try_from(clock::wall_clock_now().await?.as_second()).map_err(|_| ErrorKind::InvalidData)?;
    let mut answer = String::new();
    Completion {
        id: "chatcmpl-single-token-probe", created, model: MODEL,
        content: &content, finish: Finish::Length,
        prompt_tokens: 1, completion_tokens: 1,
    }.write_json(&mut answer).map_err(|_| ErrorKind::OutOfMemory)?;
    let mut response = handle.ok().await?;
    response.append_header("Content-Type", "application/json");
    response.append_header("X-Polytime-Input-Token", &alloc::format!("{}", request.token_id));
    response.append_header("X-Polytime-Next-Token", &alloc::format!("{next}"));
    response.body(answer.as_bytes()).await
}

async fn failure(handle: HttpHandle, status: u16, message: &str, kind: &str) -> Result<HttpResponse> {
    let mut body = String::new();
    Error { message, kind, parameter: None, code: None }.write_json(&mut body).map_err(|_| ErrorKind::OutOfMemory)?;
    let mut response = handle.response(status).await?;
    response.append_header("Content-Type", "application/json");
    response.body(body.as_bytes()).await
}

fn conversation(request: &Chat<'_, MESSAGES>) -> Option<String> {
    let mut prompt = String::new();
    let mut messages = request.messages.iter().flatten();
    let first = messages.next()?;
    prompt.push_str("<|im_start|>system\n");
    let mut first_exchange = Some(first);
    if first.role == Role::System {
        for ch in first.content.chars() { prompt.push(ch); }
        first_exchange = None;
    } else {
        prompt.push_str("You are Qwen, created by Alibaba Cloud. You are a helpful assistant.");
    }
    prompt.push_str("<|im_end|>\n");
    let mut has_user = false;
    for message in first_exchange.into_iter().chain(messages) {
        let role = match message.role {
            Role::User => { has_user = true; "user" },
            Role::Assistant => "assistant",
            Role::System | Role::Developer => return None,
        };
        prompt.push_str("<|im_start|>");
        prompt.push_str(role);
        prompt.push('\n');
        for ch in message.content.chars() { prompt.push(ch); }
        prompt.push_str("<|im_end|>\n");
    }
    if !has_user { return None; }
    prompt.push_str("<|im_start|>assistant\n");
    Some(prompt)
}

struct Output {
    content: String,
    deltas: Vec<String>,
    prompt_ids: Vec<usize>,
    generated_ids: Vec<usize>,
    samples: Vec<wasm_direct_service_ai_inference_protocol::sampling::Sample>,
    prompt_tokens: usize,
    completion_tokens: usize,
    finish: Finish,
}

enum StreamChunk {
    Content { token_id: Option<usize>, text: String },
    Finish(Finish),
}

/// A live decoder that returns each generated model token as one SSE event.
struct DirectStream {
    prompt: Vec<usize>,
    limit: usize,
    decode: model::Decode,
    model: &'static model::Model,
    token: usize,
    generated: usize,
    tokenizer: &'static tokenizer::OfficialTokenizer,
    held_bytes: Vec<u8>,
    pending_finish: Option<Finish>,
    ended: bool,
}

impl DirectStream {
    fn prepare(request: &Chat<'_, MESSAGES>, model: &'static model::Model) -> Option<Self> {
        let prompt = conversation(request)?;
        let tokens = model.tokenizer.encode(&prompt)?;
        let limit = request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
        let capacity = tokens.len().checked_add(limit)?;
        if tokens.is_empty() || limit == 0 || limit > GENERATION_CAPACITY {
            return None;
        }
        let (&token, prefix) = tokens.split_last()?;
        let decode = prepared_decode(model, &tokens, prefix, capacity)?;
        Some(Self {
            prompt: tokens, limit, decode, model, token, generated: 0,
            tokenizer: &model.tokenizer, held_bytes: Vec::new(),
            pending_finish: None, ended: false,
        })
    }

    fn prompt_ids(&self) -> &[usize] { &self.prompt }

    fn next_chunk(&mut self) -> Option<StreamChunk> {
        if let Some(finish) = self.pending_finish.take() {
            if !self.held_bytes.is_empty() {
                let text = String::from_utf8_lossy(&self.held_bytes).into_owned();
                self.held_bytes.clear();
                self.pending_finish = Some(finish);
                return Some(StreamChunk::Content { token_id: None, text });
            }
            self.ended = true;
            return Some(StreamChunk::Finish(finish));
        }
        if self.ended { return None; }
        if self.generated == self.limit {
            self.pending_finish = Some(Finish::Length);
            return self.next_chunk();
        }
        let next = requested_decode_step(self.model, &mut self.decode, self.token)?;
        self.generated += 1;
        if tokenizer::OfficialTokenizer::is_stop(next) {
            self.pending_finish = Some(Finish::Stop);
            return Some(StreamChunk::Content {
                token_id: Some(next), text: String::new(),
            });
        }
        self.token = next;
        self.held_bytes.extend_from_slice(&self.tokenizer.piece_bytes(next)?);
        let taken = match core::str::from_utf8(&self.held_bytes) {
            Ok(text) => text.len(),
            Err(error) => error.valid_up_to(),
        };
        let text = String::from(core::str::from_utf8(self.held_bytes.get(..taken)?).ok()?);
        self.held_bytes.drain(..taken);
        Some(StreamChunk::Content { token_id: Some(next), text })
    }
}

struct DirectStreamState {
    id: String,
    created: u64,
    model: DirectStream,
    phase: u8,
}

fn stream_event(
    id: &str, created: u64, delta: Delta<'_>, token_ids: Option<&[usize]>,
    prompt_token_ids: Option<&[usize]>,
) -> Result<Vec<u8>> {
    let mut event = String::new();
    Chunk { id, created, model: MODEL, delta }
        .write_event_with_ids(&mut event, token_ids, prompt_token_ids)
        .map_err(|_| ErrorKind::OutOfMemory)?;
    Ok(event.into_bytes())
}

fn infer(request: &Chat<'_, MESSAGES>, model: &model::Model, _body: &[u8]) -> Option<Output> {
    let prompt = conversation(request)?;
    let tokens = model.tokenizer.encode(&prompt)?;
    let limit = request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
    let capacity = tokens.len().checked_add(limit)?;
    if limit == 0 {
        return Some(Output {
            content: String::new(), deltas: Vec::new(), prompt_tokens: tokens.len(),
            completion_tokens: 0, finish: Finish::Length,
            prompt_ids: tokens, generated_ids: Vec::new(),
            samples: Vec::new(),
        });
    }
    let (last, prefix) = tokens.split_last()?;
    let mut decode = prepared_decode(model, &tokens, prefix, capacity)?;
    let mut produced = Vec::new();
    let mut samples = Vec::new();
    let mut finish = Finish::Length;
    let mut next = requested_decode_step(model, &mut decode, *last)?;
    loop {
        if tokenizer::OfficialTokenizer::is_stop(next) { finish = Finish::Stop; break; }
        produced.push(next);
        let more = produced.len() < limit;
        // The next step runs while the report passes read the held logits;
        // the report's answer is built once that step's logits are taken.
        if more { decode.begin(model, next)?; }
        if request.logprobs { decode.rank_sample(next, request.top_logprobs)?; }
        if more { next = decode.finish()?; }
        if request.logprobs { samples.push(decode.take_sample()?); }
        if !more { break; }
    }
    let deltas = model.tokenizer.deltas(&produced)?;
    Some(Output {
        content: deltas.concat(), deltas, prompt_tokens: tokens.len(),
        completion_tokens: produced.len(), finish,
        prompt_ids: tokens, generated_ids: produced,
        samples,
    })
}

#[cfg_attr(feature = "export", offload(route = "^/v1/chat/completions/?$", method = "POST",
    protocol = "L7/http"))]
pub async fn handle(mut handle: HttpHandle) -> Result<HttpResponse> {
    let body = handle.body().await?;
    if body.len() > REQUEST_BYTES {
        return failure(handle, 413, "Request body exceeds capacity.", "invalid_request_error").await;
    }
    #[cfg(feature = "diagnostic")]
    if let Ok(request) = serde_json::from_slice::<LayerTraceRequest>(&body) {
        return layer_trace(handle, request).await;
    }
    #[cfg(feature = "single-token-probe")]
    if let Ok(request) = serde_json::from_slice::<SingleTokenProbe>(&body) {
        return single_token_probe(handle, request).await;
    }
    let Some(request) = core::str::from_utf8(&body).ok().and_then(Chat::<MESSAGES>::parse_gpt_oss) else {
        return failure(handle, 400, "Invalid text-chat request.", "invalid_request_error").await;
    };
    if !request.model.is(MODEL) {
        return failure(handle, 404, "Requested model is unavailable.", "model_not_found").await;
    }
    if request.max_tokens.is_some_and(|limit| limit > GENERATION_CAPACITY) {
        return failure(handle, 400, "Requested completion length exceeds capacity.", "invalid_request_error").await;
    }
    #[cfg(feature = "diagnostic")]
    if request.max_tokens == Some(0) && request.stream == Some(true) {
        let model = match model::ensure_loaded().await {
            Ok(model) => model,
            Err(stage) => return failure(handle, 503, stage, "service_unavailable").await,
        };
        let Some(first) = conversation(&request)
            .and_then(|prompt| model.tokenizer.encode(&prompt))
            .and_then(|tokens| tokens.first().copied())
        else {
            return failure(handle, 500, "QWEN diagnostic tokenization failed", "server_error").await;
        };
        let Some(answer) = model::diagnostic(model, first) else {
            return failure(handle, 500, "QWEN diagnostic activation failed", "server_error").await;
        };
        let mut response = handle.ok().await?;
        response.append_header("Content-Type", "application/json");
        return response.body(answer.as_bytes()).await;
    }
    if request.max_tokens == Some(0) {
        let created = u64::try_from(clock::wall_clock_now().await?.as_second()).map_err(|_| ErrorKind::InvalidData)?;
        let mut answer = String::new();
        Completion { id: "chatcmpl-control", created, model: MODEL, content: "", finish: Finish::Length, prompt_tokens: 0, completion_tokens: 0 }.write_json(&mut answer).map_err(|_| ErrorKind::OutOfMemory)?;
        let mut response = handle.ok().await?;
        response.append_header("Content-Type", "application/json");
        response.append_header("X-Polytime-Control", "no-decoder");
        return response.body(answer.as_bytes()).await;
    }
    let model = match model::ensure_loaded().await {
        Ok(model) => model,
        Err(stage) => return failure(handle, 503, stage, "service_unavailable").await,
    };
    let created = u64::try_from(clock::wall_clock_now().await?.as_second()).map_err(|_| ErrorKind::InvalidData)?;
    if request.stream == Some(true) {
        let Some(model) = DirectStream::prepare(&request, model) else {
            return failure(handle, 400, "The Qwen prompt exceeds model bounds.", "invalid_request_error").await;
        };
        let mut random = [0_u8; ID_BYTES];
        clock::fill_random(&mut random).await?;
        let mut id = String::from("chatcmpl-");
        for byte in random { write!(&mut id, "{byte:02x}").map_err(|_| ErrorKind::OutOfMemory)?; }
        let stream = wasm_direct_core::futures::stream::unfold(
            DirectStreamState { id, created, model, phase: 0 },
            |mut state| async move {
                let item: Result<Vec<u8>> = match state.phase {
                    0 => {
                        state.phase = 1;
                        stream_event(&state.id, state.created, Delta::RoleWithEmptyContent,
                            None, Some(state.model.prompt_ids()))
                    }
                    1 => match state.model.next_chunk() {
                        Some(StreamChunk::Content { token_id, text }) => {
                            let ids = token_id.as_ref().map(core::slice::from_ref);
                            stream_event(&state.id, state.created, Delta::Content(&text), ids, None)
                        }
                        Some(StreamChunk::Finish(finish)) => {
                            state.phase = 2;
                            stream_event(&state.id, state.created,
                                Delta::FinishWithEmptyContent(finish), Some(&[]), None)
                        }
                        None => {
                            state.phase = 3;
                            Err(ErrorKind::InvalidData.into())
                        }
                    },
                    2 => {
                        state.phase = 3;
                        Ok(wasm_direct_service_ai_inference_protocol::consts::SSE_DONE.as_bytes().to_vec())
                    }
                    _ => return None,
                };
                Some((item, state))
            },
        );
        let mut response = handle.ok().await?;
        response.append_header("Content-Type", "text/event-stream");
        return response.send_stream(stream).await;
    }
    let Some(output) = infer(&request, model, &body) else {
        return failure(handle, 500, "The Qwen decoder refused this request.", "server_error").await;
    };
    let mut random = [0_u8; ID_BYTES];
    clock::fill_random(&mut random).await?;
    let mut id = String::from("chatcmpl-");
    for byte in random { write!(&mut id, "{byte:02x}").map_err(|_| ErrorKind::OutOfMemory)?; }
    let mut answer = String::new();
    Completion { id: &id, created, model: MODEL, content: &output.content, finish: output.finish, prompt_tokens: output.prompt_tokens, completion_tokens: output.completion_tokens }
        .write_json_with_sampling(&mut answer,
            request.return_token_ids.then_some(output.generated_ids.as_slice()),
            request.return_token_ids.then_some(output.prompt_ids.as_slice()),
            None, request.logprobs.then_some(output.samples.as_slice()),
            |token| model.tokenizer.piece_bytes(token))
        .map_err(|_| ErrorKind::OutOfMemory)?;
    let mut response = handle.ok().await?;
    response.append_header("Content-Type", "application/json");
    response.body(answer.as_bytes()).await
}
