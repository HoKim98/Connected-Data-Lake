//! The OpenAI `/v1/completions` and `/v1/chat/completions` protocol: one
//! request parser for both routes and the response and stream bodies.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use serde_json::{Map, Value, json};

pub use crate::consts::openai::DONE;
use crate::{Fault, sampler::Sampling};

/// The route a request came in on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// `/v1/completions`.
    Completions,
    /// `/v1/chat/completions`.
    Chat,
}

/// A completion prompt: text, or token ids.
#[derive(Clone, Debug)]
pub enum Prompt {
    /// The prompt text.
    Text(String),
    /// The prompt token ids.
    Ids(Vec<u32>),
}

/// One parsed request.
#[derive(Clone, Debug)]
pub struct Request {
    /// The route the request came in on.
    pub endpoint: Endpoint,
    /// The deployment name.
    pub model: String,
    /// The completion prompt; a chat request renders its messages instead.
    pub prompt: Option<Prompt>,
    /// The completion length limit.
    pub max_tokens: Option<usize>,
    /// The completion length before a stop token ends it.
    pub min_tokens: usize,
    /// The sampling fields.
    pub sampling: Sampling,
    /// The stop strings.
    pub stop: Vec<String>,
    /// The stop token ids.
    pub stop_ids: Vec<u32>,
    /// Whether the end-of-sequence tokens leave the generation running.
    pub ignore_eos: bool,
    /// Whether the answer streams as server-sent events.
    pub stream: bool,
    /// Whether the stream ends with a usage chunk.
    pub usage_in_stream: bool,
    /// Whether the answer carries the token ids.
    pub return_token_ids: bool,
    /// The alternatives per token of the log-probability report.
    pub logprobs: Option<usize>,
    /// Whether the chat template opens the assistant turn.
    pub add_generation_prompt: bool,
    /// Whether the chat template continues the last message.
    pub continue_final_message: bool,
    /// Whether the tokenizer adds its special tokens.
    pub add_special_tokens: bool,
    /// Whether decoding leaves the special tokens out.
    pub skip_special_tokens: bool,
    /// Whether a completion answer repeats the prompt text.
    pub echo: bool,
    /// The whole request document.
    pub body: Value,
}

/// The non-negative integer `key` of `value`, when present.
fn unsigned(value: &Value, key: &str) -> Result<Option<usize>, Fault> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(item) => item
            .as_u64()
            .and_then(|count| usize::try_from(count).ok())
            .map(Some)
            .ok_or_else(|| {
                Fault::invalid(format!("`{key}` takes a non-negative integer"))
            }),
    }
}

/// The binary32 value nearest to `value`.
#[expect(
    clippy::as_conversions,
    reason = "the conversion rounds to the nearest binary32, the width the \
sampler reads"
)]
fn narrow(value: f64) -> f32 {
    value as f32
}

/// The number `key` of `value`, `default` when absent.
fn real(value: &Value, key: &str, default: f32) -> Result<f32, Fault> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(item) => item
            .as_f64()
            .map(narrow)
            .ok_or_else(|| Fault::invalid(format!("`{key}` takes a number"))),
    }
}

/// The boolean `key` of `value`, `default` when absent.
fn flag(value: &Value, key: &str, default: bool) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(default)
}

/// The token ids an array of integers spells.
fn ids(value: &Value) -> Option<Vec<u32>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_u64().and_then(|id| u32::try_from(id).ok()))
        .collect()
}

impl Request {
    /// Parses a request body that arrived on `endpoint`.
    pub fn parse(endpoint: Endpoint, bytes: &[u8]) -> Result<Self, Fault> {
        let body: Value = serde_json::from_slice(bytes).map_err(|error| {
            Fault::invalid(format!("invalid JSON body: {error}"))
        })?;
        if !body.is_object() {
            return Err(Fault::invalid("the body is a JSON object"));
        }
        let model = body
            .get("model")
            .and_then(Value::as_str)
            .ok_or_else(|| Fault::invalid("`model` names the deployment"))?
            .to_string();
        if unsigned(&body, "n")?.unwrap_or(1) != 1
            || unsigned(&body, "best_of")?.unwrap_or(1) != 1
        {
            return Err(Fault::invalid("one choice per request"));
        }
        let prompt = match endpoint {
            Endpoint::Completions => {
                let prompt = body
                    .get("prompt")
                    .ok_or_else(|| Fault::invalid("`prompt` is required"))?;
                Some(match prompt {
                    Value::String(text) => Prompt::Text(text.clone()),
                    Value::Array(items)
                        if items.len() == 1 && items[0].is_string() =>
                    {
                        Prompt::Text(
                            items[0].as_str().unwrap_or("").to_string(),
                        )
                    }
                    Value::Array(items)
                        if items.len() == 1 && items[0].is_array() =>
                    {
                        Prompt::Ids(ids(&items[0]).ok_or_else(|| {
                            Fault::invalid("token ids are integers")
                        })?)
                    }
                    Value::Array(_) => {
                        Prompt::Ids(ids(prompt).ok_or_else(|| {
                            Fault::invalid("one prompt per request")
                        })?)
                    }
                    _ => {
                        return Err(Fault::invalid(
                            "`prompt` is text or token ids",
                        ));
                    }
                })
            }
            Endpoint::Chat => {
                if !body.get("messages").is_some_and(Value::is_array) {
                    return Err(Fault::invalid("`messages` is required"));
                }
                None
            }
        };
        let logprobs = match endpoint {
            Endpoint::Completions => unsigned(&body, "logprobs")?,
            Endpoint::Chat => {
                if flag(&body, "logprobs", false) {
                    Some(unsigned(&body, "top_logprobs")?.unwrap_or(0))
                } else {
                    None
                }
            }
        };
        let stop = match body.get("stop") {
            Some(Value::String(text)) => alloc::vec![text.clone()],
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect(),
            _ => Vec::new(),
        };
        let top_k = match body.get("top_k").and_then(Value::as_i64) {
            Some(count) if count > 0 => usize::try_from(count).unwrap_or(0),
            _ => 0,
        };
        let sampling = Sampling {
            temperature: real(&body, "temperature", 1.0)?,
            top_k,
            top_p: real(&body, "top_p", 1.0)?,
            min_p: real(&body, "min_p", 0.0)?,
            repetition: real(&body, "repetition_penalty", 1.0)?,
            presence: real(&body, "presence_penalty", 0.0)?,
            frequency: real(&body, "frequency_penalty", 0.0)?,
            seed: body
                .get("seed")
                .and_then(Value::as_i64)
                .map(i64::cast_unsigned),
        };
        let max_tokens = match unsigned(&body, "max_completion_tokens")? {
            Some(count) => Some(count),
            None => unsigned(&body, "max_tokens")?,
        };
        Ok(Self {
            endpoint,
            model,
            prompt,
            max_tokens,
            min_tokens: unsigned(&body, "min_tokens")?.unwrap_or(0),
            sampling,
            stop,
            stop_ids: body
                .get("stop_token_ids")
                .and_then(ids)
                .unwrap_or_default(),
            ignore_eos: flag(&body, "ignore_eos", false),
            stream: flag(&body, "stream", false),
            usage_in_stream: body
                .get("stream_options")
                .is_some_and(|options| flag(options, "include_usage", false)),
            return_token_ids: flag(&body, "return_token_ids", false),
            logprobs,
            add_generation_prompt: flag(&body, "add_generation_prompt", true),
            continue_final_message: flag(
                &body,
                "continue_final_message",
                false,
            ),
            add_special_tokens: flag(
                &body,
                "add_special_tokens",
                endpoint == Endpoint::Completions,
            ),
            skip_special_tokens: flag(&body, "skip_special_tokens", true),
            echo: flag(&body, "echo", false),
            body,
        })
    }
}

/// One generated token as the API reports it.
#[derive(Clone, Debug)]
pub struct Emitted {
    /// The token id.
    pub id: u32,
    /// The detokenized bytes.
    pub text: Vec<u8>,
    /// The log probability.
    pub logprob: f32,
    /// The best alternatives: id, bytes and log probability.
    pub top: Vec<(u32, Vec<u8>, f32)>,
}

/// `bytes` as text, invalid sequences replaced.
fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// `bytes` as a JSON array of numbers.
fn bytes_value(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|byte| json!(byte)).collect())
}

/// `value` as a JSON number, `-9999.0` when it is infinite or NaN.
fn number(value: f32) -> Value {
    if value.is_finite() {
        json!(value)
    } else {
        json!(-9999.0)
    }
}

/// The `logprobs` member of a choice for `tokens`, `offset` bytes into the
/// text.
pub fn logprobs(
    endpoint: Endpoint,
    tokens: &[Emitted],
    offset: usize,
) -> Value {
    match endpoint {
        Endpoint::Completions => {
            let mut at = offset;
            let mut offsets = Vec::new();
            for token in tokens {
                offsets.push(json!(at));
                at += token.text.len();
            }
            json!({
                "tokens": tokens.iter().map(|token| json!(lossy(&token.text))).collect::<Vec<_>>(),
                "token_logprobs": tokens.iter().map(|token| number(token.logprob)).collect::<Vec<_>>(),
                "top_logprobs": tokens.iter().map(|token| {
                    let mut map = Map::new();
                    for (_, text, logprob) in &token.top {
                        map.insert(lossy(text), number(*logprob));
                    }
                    Value::Object(map)
                }).collect::<Vec<_>>(),
                "text_offset": offsets,
            })
        }
        Endpoint::Chat => json!({
            "content": tokens.iter().map(|token| json!({
                "token": lossy(&token.text),
                "logprob": number(token.logprob),
                "bytes": bytes_value(&token.text),
                "top_logprobs": token.top.iter().map(|(_, text, logprob)| json!({
                    "token": lossy(text),
                    "logprob": number(*logprob),
                    "bytes": bytes_value(text),
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }),
    }
}

/// The whole answer of a finished request.
pub fn answer(
    request: &Request,
    id: &str,
    created: u64,
    text: &str,
    tokens: &[Emitted],
    prompt: &[u32],
    finish: &str,
) -> Value {
    let usage = json!({"prompt_tokens": prompt.len(), "completion_tokens": tokens.len(), "total_tokens": prompt.len() + tokens.len()});
    let token_ids: Vec<u32> = tokens.iter().map(|token| token.id).collect();
    let logprobs = request
        .logprobs
        .map_or(Value::Null, |_| logprobs(request.endpoint, tokens, 0));
    match request.endpoint {
        Endpoint::Completions => {
            let mut choice = json!({"index": 0, "text": text, "logprobs": logprobs, "finish_reason": finish, "stop_reason": Value::Null});
            if request.return_token_ids {
                choice["prompt_token_ids"] = json!(prompt);
                choice["token_ids"] = json!(token_ids);
            }
            json!({"id": id, "object": "text_completion", "created": created, "model": request.model, "choices": [choice], "usage": usage})
        }
        Endpoint::Chat => {
            let mut choice = json!({
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "logprobs": logprobs,
                "finish_reason": finish,
                "stop_reason": Value::Null,
            });
            let mut body = json!({"id": id, "object": "chat.completion", "created": created, "model": request.model, "usage": usage});
            if request.return_token_ids {
                choice["token_ids"] = json!(token_ids);
                body["prompt_token_ids"] = json!(prompt);
            }
            body["choices"] = json!([choice]);
            body
        }
    }
}

/// One server-sent event chunk; `first` opens the assistant turn.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one member of the OpenAI chunk body, and the \
stream names every member in place"
)]
pub fn chunk(
    request: &Request,
    id: &str,
    created: u64,
    text: &str,
    tokens: &[Emitted],
    offset: usize,
    finish: Option<&str>,
    first: bool,
    prompt: Option<&[u32]>,
) -> Vec<u8> {
    let logprobs = match request.logprobs {
        Some(_) if !tokens.is_empty() => {
            logprobs(request.endpoint, tokens, offset)
        }
        _ => Value::Null,
    };
    let finish = finish.map_or(Value::Null, |reason| json!(reason));
    let mut body = match request.endpoint {
        Endpoint::Completions => {
            let mut choice = json!({"index": 0, "text": text, "logprobs": logprobs, "finish_reason": finish});
            if request.return_token_ids {
                choice["token_ids"] = json!(
                    tokens.iter().map(|token| token.id).collect::<Vec<_>>()
                );
                if let Some(prompt) = prompt {
                    choice["prompt_token_ids"] = json!(prompt);
                }
            }
            json!({"id": id, "object": "text_completion", "created": created, "model": request.model, "choices": [choice]})
        }
        Endpoint::Chat => {
            let delta = if first {
                json!({"role": "assistant", "content": text})
            } else {
                json!({"content": text})
            };
            let mut choice = json!({"index": 0, "delta": delta, "logprobs": logprobs, "finish_reason": finish});
            if request.return_token_ids {
                choice["token_ids"] = json!(
                    tokens.iter().map(|token| token.id).collect::<Vec<_>>()
                );
            }
            let mut body = json!({"id": id, "object": "chat.completion.chunk", "created": created, "model": request.model, "choices": [choice]});
            if let (true, Some(prompt)) = (request.return_token_ids, prompt) {
                body["prompt_token_ids"] = json!(prompt);
            }
            body
        }
    };
    if body.get("choices").is_none() {
        body["choices"] = json!([]);
    }
    event(&body)
}

/// The usage chunk a stream with `include_usage` ends with.
pub fn usage_chunk(
    request: &Request,
    id: &str,
    created: u64,
    prompt: usize,
    completion: usize,
) -> Vec<u8> {
    let object = if request.endpoint == Endpoint::Chat {
        "chat.completion.chunk"
    } else {
        "text_completion"
    };
    event(&json!({
        "id": id, "object": object, "created": created, "model": request.model, "choices": [],
        "usage": {"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion},
    }))
}

/// `data: <json>\n\n`.
pub fn event(body: &Value) -> Vec<u8> {
    let mut out = Vec::from(&b"data: "[..]);
    out.extend(serde_json::to_vec(body).unwrap_or_default());
    out.extend_from_slice(b"\n\n");
    out
}

/// An OpenAI error body.
pub fn error(fault: &Fault) -> Vec<u8> {
    serde_json::to_vec(&json!({"error": {"message": fault.message, "type": fault.kind, "param": Value::Null, "code": fault.status}})).unwrap_or_default()
}
