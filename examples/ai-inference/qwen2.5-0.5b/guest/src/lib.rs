//! Qwen2.5-0.5B-Instruct HTTP guest.

#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![feature(core_float_math)]
#![no_std]

extern crate alloc;

mod consts;
pub mod model;
pub mod tokenizer;

use crate::consts::{
    DEFAULT_MAX_TOKENS, GENERATION_CAPACITY, ID_BYTES, MESSAGES, MODEL,
    REQUEST_BYTES,
};
use alloc::{string::String, vec::Vec};
use core::fmt::Write;
#[cfg(feature = "export")]
use wasm_direct_core::export;
use wasm_direct_core::{builtins::clock, error::ErrorKind, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse};
#[cfg(feature = "export")]
use wasm_direct_http::{LazyHttpHandle, offload};
use wasm_direct_service_ai_inference_protocol::{
    error::Error,
    request::{Chat, Role},
    response::{Completion, Finish},
    stream::{Chunk, Delta},
};
fn prepared_decode(
    model: &model::Model,
    tokens: &[usize],
    capacity: usize,
) -> Option<model::Decode> {
    let mut decode = model::Decode::new(model, capacity)?;
    decode.prefill(model, tokens)?;
    Some(decode)
}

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
        for ch in first.content.chars() {
            prompt.push(ch);
        }
        first_exchange = None;
    } else {
        prompt.push_str("You are Qwen, created by Alibaba Cloud. You are a helpful assistant.");
    }
    prompt.push_str("<|im_end|>\n");
    let mut has_user = false;
    for message in first_exchange.into_iter().chain(messages) {
        let role = match message.role {
            Role::User => {
                has_user = true;
                "user"
            }
            Role::Assistant => "assistant",
            Role::System | Role::Developer => return None,
        };
        prompt.push_str("<|im_start|>");
        prompt.push_str(role);
        prompt.push('\n');
        for ch in message.content.chars() {
            prompt.push(ch);
        }
        prompt.push_str("<|im_end|>\n");
    }
    if !has_user {
        return None;
    }
    prompt.push_str("<|im_start|>assistant\n");
    Some(prompt)
}

struct Output {
    content: String,
    prompt_ids: Vec<usize>,
    generated_ids: Vec<usize>,
    samples: Vec<wasm_direct_service_ai_inference_protocol::sampling::Sample>,
    prompt_tokens: usize,
    completion_tokens: usize,
    finish: Finish,
}

enum StreamChunk {
    Content {
        token_id: Option<usize>,
        text: String,
    },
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
    fn prepare(
        request: &Chat<'_, MESSAGES>,
        model: &'static model::Model,
    ) -> Option<Self> {
        let prompt = conversation(request)?;
        let tokens = model.tokenizer.encode(&prompt)?;
        let limit = request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
        let capacity = tokens.len().checked_add(limit)?;
        if tokens.is_empty() || limit == 0 || limit > GENERATION_CAPACITY {
            return None;
        }
        let &token = tokens.last()?;
        let decode = prepared_decode(model, &tokens, capacity)?;
        Some(Self {
            prompt: tokens,
            limit,
            decode,
            model,
            token,
            generated: 0,
            tokenizer: &model.tokenizer,
            held_bytes: Vec::new(),
            pending_finish: None,
            ended: false,
        })
    }

    fn prompt_ids(&self) -> &[usize] {
        &self.prompt
    }

    fn next_chunk(&mut self) -> Option<StreamChunk> {
        if let Some(finish) = self.pending_finish.take() {
            if !self.held_bytes.is_empty() {
                let text =
                    String::from_utf8_lossy(&self.held_bytes).into_owned();
                self.held_bytes.clear();
                self.pending_finish = Some(finish);
                return Some(StreamChunk::Content {
                    token_id: None,
                    text,
                });
            }
            self.ended = true;
            return Some(StreamChunk::Finish(finish));
        }
        if self.ended {
            return None;
        }
        if self.generated == self.limit {
            self.pending_finish = Some(Finish::Length);
            return self.next_chunk();
        }
        let next =
            model::decode_step(self.model, &mut self.decode, self.token)?;
        self.generated += 1;
        if tokenizer::OfficialTokenizer::is_stop(next) {
            self.pending_finish = Some(Finish::Stop);
            return Some(StreamChunk::Content {
                token_id: Some(next),
                text: String::new(),
            });
        }
        self.token = next;
        self.held_bytes
            .extend_from_slice(&self.tokenizer.piece_bytes(next)?);
        let taken = match core::str::from_utf8(&self.held_bytes) {
            Ok(text) => text.len(),
            Err(error) => error.valid_up_to(),
        };
        let text = String::from(
            core::str::from_utf8(self.held_bytes.get(..taken)?).ok()?,
        );
        self.held_bytes.drain(..taken);
        Some(StreamChunk::Content {
            token_id: Some(next),
            text,
        })
    }
}

struct DirectStreamState {
    id: String,
    created: u64,
    model: DirectStream,
    phase: u8,
}

fn stream_event(
    id: &str,
    created: u64,
    delta: Delta<'_>,
    token_ids: Option<&[usize]>,
    prompt_token_ids: Option<&[usize]>,
) -> Result<Vec<u8>> {
    let mut event = String::new();
    Chunk {
        id,
        created,
        model: MODEL,
        delta,
    }
    .write_event_with_ids(&mut event, token_ids, prompt_token_ids)
    .map_err(|_| ErrorKind::OutOfMemory)?;
    Ok(event.into_bytes())
}

fn infer(
    request: &Chat<'_, MESSAGES>,
    model: &model::Model,
    _body: &[u8],
) -> Option<Output> {
    let prompt = conversation(request)?;
    let tokens = model.tokenizer.encode(&prompt)?;
    let limit = request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
    let capacity = tokens.len().checked_add(limit)?;
    if limit == 0 {
        return Some(Output {
            content: String::new(),
            prompt_tokens: tokens.len(),
            completion_tokens: 0,
            finish: Finish::Length,
            prompt_ids: tokens,
            generated_ids: Vec::new(),
            samples: Vec::new(),
        });
    }
    let last = tokens.last()?;
    let mut decode = prepared_decode(model, &tokens, capacity)?;
    let mut produced = Vec::new();
    let mut samples = Vec::new();
    let mut finish = Finish::Length;
    let mut next = model::decode_step(model, &mut decode, *last)?;
    loop {
        if tokenizer::OfficialTokenizer::is_stop(next) {
            finish = Finish::Stop;
            break;
        }
        produced.push(next);
        let more = produced.len() < limit;
        // The next step runs while the report passes read the held logits;
        // the report's answer is built once that step's logits are taken.
        if more {
            decode.begin(model, next)?;
        }
        if request.logprobs {
            decode.rank_sample(next, request.top_logprobs)?;
        }
        if more {
            next = decode.finish()?;
        }
        if request.logprobs {
            samples.push(decode.take_sample()?);
        }
        if !more {
            break;
        }
    }
    let deltas = model.tokenizer.deltas(&produced)?;
    Some(Output {
        content: deltas.concat(),
        prompt_tokens: tokens.len(),
        completion_tokens: produced.len(),
        finish,
        prompt_ids: tokens,
        generated_ids: produced,
        samples,
    })
}

#[cfg_attr(
    feature = "export",
    offload(
        route = "^/v1/(chat/)?completions/?$",
        method = "POST",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    if handle
        .path()
        .trim_end_matches('/')
        .ends_with("/chat/completions")
    {
        chat(handle).await
    } else {
        complete(handle).await
    }
}

/// `/v1/chat/completions`.
async fn chat(mut handle: HttpHandle) -> Result<HttpResponse> {
    let body = handle.body().await?;
    if body.len() > REQUEST_BYTES {
        return failure(
            handle,
            413,
            "Request body exceeds capacity.",
            "invalid_request_error",
        )
        .await;
    }
    let Some(request) = core::str::from_utf8(&body)
        .ok()
        .and_then(Chat::<MESSAGES>::parse_gpt_oss)
    else {
        return failure(
            handle,
            400,
            "Invalid text-chat request.",
            "invalid_request_error",
        )
        .await;
    };
    if !request.model.is(MODEL) {
        return failure(
            handle,
            404,
            "Requested model is unavailable.",
            "model_not_found",
        )
        .await;
    }
    if request
        .max_tokens
        .is_some_and(|limit| limit > GENERATION_CAPACITY)
    {
        return failure(
            handle,
            400,
            "Requested completion length exceeds capacity.",
            "invalid_request_error",
        )
        .await;
    }
    if request.max_tokens == Some(0) {
        let created = u64::try_from(clock::wall_clock_now().await?.as_second())
            .map_err(|_| ErrorKind::InvalidData)?;
        let mut answer = String::new();
        Completion {
            id: "chatcmpl-control",
            created,
            model: MODEL,
            content: "",
            finish: Finish::Length,
            prompt_tokens: 0,
            completion_tokens: 0,
        }
        .write_json(&mut answer)
        .map_err(|_| ErrorKind::OutOfMemory)?;
        let mut response = handle.ok().await?;
        response.append_header("Content-Type", "application/json");
        response.append_header("X-Polytime-Control", "no-decoder");
        return response.body(answer.as_bytes()).await;
    }
    let model = match model::ensure_loaded().await {
        Ok(model) => model,
        Err(stage) => {
            return failure(handle, 503, stage, "service_unavailable").await;
        }
    };
    let created = u64::try_from(clock::wall_clock_now().await?.as_second())
        .map_err(|_| ErrorKind::InvalidData)?;
    if request.stream == Some(true) {
        let Some(model) = DirectStream::prepare(&request, model) else {
            return failure(
                handle,
                400,
                "The Qwen prompt exceeds model bounds.",
                "invalid_request_error",
            )
            .await;
        };
        let mut random = [0_u8; ID_BYTES];
        clock::fill_random(&mut random).await?;
        let mut id = String::from("chatcmpl-");
        for byte in random {
            write!(&mut id, "{byte:02x}")
                .map_err(|_| ErrorKind::OutOfMemory)?;
        }
        let stream = wasm_direct_core::futures::stream::unfold(
            DirectStreamState {
                id,
                created,
                model,
                phase: 0,
            },
            |mut state| async move {
                let item: Result<Vec<u8>> = match state.phase {
                    0 => {
                        state.phase = 1;
                        stream_event(
                            &state.id,
                            state.created,
                            Delta::RoleWithEmptyContent,
                            None,
                            Some(state.model.prompt_ids()),
                        )
                    }
                    1 => match state.model.next_chunk() {
                        Some(StreamChunk::Content { token_id, text }) => {
                            let ids =
                                token_id.as_ref().map(core::slice::from_ref);
                            stream_event(
                                &state.id,
                                state.created,
                                Delta::Content(&text),
                                ids,
                                None,
                            )
                        }
                        Some(StreamChunk::Finish(finish)) => {
                            state.phase = 2;
                            stream_event(
                                &state.id,
                                state.created,
                                Delta::FinishWithEmptyContent(finish),
                                Some(&[]),
                                None,
                            )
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
        return failure(
            handle,
            500,
            "The Qwen decoder rejected this request.",
            "server_error",
        )
        .await;
    };
    let mut random = [0_u8; ID_BYTES];
    clock::fill_random(&mut random).await?;
    let mut id = String::from("chatcmpl-");
    for byte in random {
        write!(&mut id, "{byte:02x}").map_err(|_| ErrorKind::OutOfMemory)?;
    }
    let mut answer = String::new();
    Completion {
        id: &id,
        created,
        model: MODEL,
        content: &output.content,
        finish: output.finish,
        prompt_tokens: output.prompt_tokens,
        completion_tokens: output.completion_tokens,
    }
    .write_json_with_sampling(
        &mut answer,
        request
            .return_token_ids
            .then_some(output.generated_ids.as_slice()),
        request
            .return_token_ids
            .then_some(output.prompt_ids.as_slice()),
        None,
        request.logprobs.then_some(output.samples.as_slice()),
        |token| model.tokenizer.piece_bytes(token),
    )
    .map_err(|_| ErrorKind::OutOfMemory)?;
    let mut response = handle.ok().await?;
    response.append_header("Content-Type", "application/json");
    response.body(answer.as_bytes()).await
}

/// One streamed `/v1/completions` request over prompt token ids: every step
/// answers its token id and the log-probability of that token.
struct CompletionStream {
    decode: model::Decode,
    model: &'static model::Model,
    token: usize,
    generated: usize,
    limit: usize,
    ignore_eos: bool,
    id: String,
    created: u64,
    phase: u8,
}

fn completion_event(value: &serde_json::Value) -> Vec<u8> {
    let mut event = String::from("data: ");
    event.push_str(&serde_json::to_string(value).unwrap_or_default());
    event.push_str("\n\n");
    event.into_bytes()
}

impl CompletionStream {
    fn next_event(&mut self) -> Option<Vec<u8>> {
        let choice = |text: &str,
                      ids: &[usize],
                      logprobs: &[f32],
                      finish: Option<&str>| {
            serde_json::json!({
                "id": self.id, "object": "text_completion", "created": self.created, "model": MODEL,
                "choices": [{"index": 0, "text": text, "token_ids": ids,
                    "logprobs": {"token_logprobs": logprobs}, "finish_reason": finish}],
            })
        };
        match self.phase {
            0 if self.generated < self.limit => {
                let next = model::decode_step(
                    self.model,
                    &mut self.decode,
                    self.token,
                )?;
                let logprob = self.decode.sample(next, 1)?.logprob;
                self.generated += 1;
                self.token = next;
                if !self.ignore_eos
                    && tokenizer::OfficialTokenizer::is_stop(next)
                {
                    self.phase = 1;
                }
                let text = String::from_utf8_lossy(
                    &self.model.tokenizer.piece_bytes(next)?,
                )
                .into_owned();
                Some(completion_event(&choice(
                    &text,
                    &[next],
                    &[logprob],
                    None,
                )))
            }
            0 | 1 => {
                self.phase = 2;
                let finish = if self.generated < self.limit {
                    "stop"
                } else {
                    "length"
                };
                Some(completion_event(&choice("", &[], &[], Some(finish))))
            }
            2 => {
                self.phase = 3;
                Some(
                    wasm_direct_service_ai_inference_protocol::consts::SSE_DONE
                        .as_bytes()
                        .to_vec(),
                )
            }
            _ => None,
        }
    }
}

/// `/v1/completions` over prompt token ids, streamed.
async fn complete(mut handle: HttpHandle) -> Result<HttpResponse> {
    let body = handle.body().await?;
    if body.len() > REQUEST_BYTES {
        return failure(
            handle,
            413,
            "Request body exceeds capacity.",
            "invalid_request_error",
        )
        .await;
    }
    let Ok(request) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return failure(
            handle,
            400,
            "Invalid completion request.",
            "invalid_request_error",
        )
        .await;
    };
    let prompt = request
        .get("prompt")
        .and_then(serde_json::Value::as_array)
        .and_then(|ids| {
            ids.iter()
                .map(|id| id.as_u64().and_then(|id| usize::try_from(id).ok()))
                .collect::<Option<Vec<_>>>()
        })
        .filter(|ids| !ids.is_empty());
    let Some(prompt) = prompt else {
        return failure(
            handle,
            400,
            "The prompt names token ids.",
            "invalid_request_error",
        )
        .await;
    };
    let limit = request
        .get("max_tokens")
        .and_then(serde_json::Value::as_u64)
        .map_or(DEFAULT_MAX_TOKENS, |limit| {
            usize::try_from(limit).unwrap_or(usize::MAX)
        });
    if limit == 0 || limit > GENERATION_CAPACITY {
        return failure(
            handle,
            400,
            "Requested completion length exceeds capacity.",
            "invalid_request_error",
        )
        .await;
    }
    let ignore_eos = request
        .get("ignore_eos")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let model = match model::ensure_loaded().await {
        Ok(model) => model,
        Err(stage) => {
            return failure(handle, 503, stage, "service_unavailable").await;
        }
    };
    let Some(&token) = prompt.last() else {
        return failure(
            handle,
            400,
            "The prompt names token ids.",
            "invalid_request_error",
        )
        .await;
    };
    let Some(decode) = prompt
        .len()
        .checked_add(limit)
        .and_then(|capacity| prepared_decode(model, &prompt, capacity))
    else {
        return failure(
            handle,
            400,
            "The Qwen prompt exceeds model bounds.",
            "invalid_request_error",
        )
        .await;
    };
    let created = u64::try_from(clock::wall_clock_now().await?.as_second())
        .map_err(|_| ErrorKind::InvalidData)?;
    let mut random = [0_u8; ID_BYTES];
    clock::fill_random(&mut random).await?;
    let mut id = String::from("cmpl-");
    for byte in random {
        write!(&mut id, "{byte:02x}").map_err(|_| ErrorKind::OutOfMemory)?;
    }
    let stream = wasm_direct_core::futures::stream::unfold(
        CompletionStream {
            decode,
            model,
            token,
            generated: 0,
            limit,
            ignore_eos,
            id,
            created,
            phase: 0,
        },
        |mut state| async move {
            let event = state.next_event()?;
            Some((Ok::<_, wasm_direct_core::error::Error>(event), state))
        },
    );
    let mut response = handle.ok().await?;
    response.append_header("Content-Type", "text/event-stream");
    response.send_stream(stream).await
}
