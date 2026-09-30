//! Prompt assembly, tokenization and the decode drive over the placement.
//!
//! The checkpoint this guest decodes with is placed once and borrowed for the
//! life of the container, because the published release is tens of gigabytes
//! and every request reads the same tensors. [`crate::checkpoint`] holds that
//! placement; this module turns one parsed request into the token run the
//! decoder consumes, drives the decode, and turns the produced tokens back
//! into the text and the per-token deltas the exchange answers with.
//!
//! Every failure is a [`Refusal`], which carries the status code, the error
//! family and the sentence that failure answers with, so no path unwinds.

use alloc::{string::String, vec::Vec};
use core::fmt::Write;
use wasm_direct_core::math::elementary::Portable;

use wasm_direct_service_ai_inference_protocol::{
    request::{Chat, Role},
    response::Finish,
};

use crate::{checkpoint, consts::*, model, stage_model};

/// Why one request produced no completion.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// This container holds no checkpoint to decode with.
    CheckpointAbsent,
    /// The checkpoint disagrees with the published decoder shape.
    CheckpointRejected,
    /// The body names a model this container does not hold.
    UnknownModel,
    /// The body carries no message to answer.
    EmptyConversation,
    /// The text-chat protocol cannot represent this template input.
    UnsupportedConversation,
    /// The vocabulary covers no encoding of the prompt.
    UnencodablePrompt,
    /// The prompt and its bound outrun the context this guest serves.
    ContextExceeded,
    /// The decoder refused one step.
    DecodeRefused,
    /// The produced tokens carry no text.
    UndecodableCompletion,
}

impl Refusal {
    /// The status code this refusal answers with.
    pub const fn status(self) -> u16 {
        match self {
            Self::EmptyConversation
            | Self::UnsupportedConversation
            | Self::UnencodablePrompt => BAD_REQUEST,
            Self::UnknownModel => NOT_FOUND,
            Self::ContextExceeded => TOO_LARGE,
            Self::CheckpointAbsent
            | Self::CheckpointRejected
            => UNAVAILABLE,
            Self::DecodeRefused | Self::UndecodableCompletion => INTERNAL_ERROR,
        }
    }

    /// The error family this refusal belongs to.
    pub const fn kind(self) -> &'static str {
        match self {
            Self::EmptyConversation
            | Self::UnsupportedConversation
            | Self::UnencodablePrompt
            | Self::ContextExceeded => INVALID_REQUEST,
            Self::UnknownModel => MODEL_NOT_FOUND,
            Self::CheckpointAbsent
            | Self::CheckpointRejected
            => SERVICE_UNAVAILABLE,
            Self::DecodeRefused | Self::UndecodableCompletion => SERVER_ERROR,
        }
    }

    /// What this refusal states.
    pub const fn message(self) -> &'static str {
        match self {
            Self::CheckpointAbsent => {
                "This endpoint holds no checkpoint to decode with."
            }
            Self::CheckpointRejected => {
                "The checkpoint disagrees with the published decoder shape."
            }
            Self::UnknownModel => MODEL_ERROR,
            Self::EmptyConversation => "The request carries no message.",
            Self::UnsupportedConversation => {
                "The conversation places a system or developer message after the first message."
            }
            Self::UnencodablePrompt => {
                "The vocabulary covers no encoding of the prompt."
            }
            Self::ContextExceeded => {
                "The prompt and its bound outrun the served context."
            }
            Self::DecodeRefused => "The decoder refused a step.",
            Self::UndecodableCompletion => "The produced tokens carry no text.",
        }
    }
}

/// What one served request decoded.
pub struct Output {
    /// The whole completion, as one text.
    pub content: String,
    /// The completion one delta per generated token, in order.
    pub deltas: Vec<String>,
    /// Tokens the prompt occupied.
    pub prompt_tokens: usize,
    /// Exact prompt IDs used by the decoder and the prefix-cache key.
    pub prompt_token_ids: Vec<usize>,
    /// Initialized key/value tokens reused from an earlier request.
    pub cached_prompt_tokens: usize,
    /// Tokens the completion produced.
    pub completion_tokens: usize,
    /// What ended the completion.
    pub finish: Finish,
    /// Exact generated IDs, including Harmony control and hidden-channel IDs.
    pub token_ids: Vec<usize>,
    pub samples: Vec<wasm_direct_service_ai_inference_protocol::sampling::Sample>,
}

pub fn conversation(
    request: &Chat<'_, MESSAGES>,
    unix_seconds: u64,
) -> core::result::Result<String, Refusal> {
    let mut prompt = String::new();
    let days = unix_seconds / 86_400;
    let (year, month, day) = civil_from_unix_days(days);
    prompt.push_str("<|start|>system<|message|>You are ChatGPT, a large language model trained by OpenAI.\n");
    prompt.push_str("Knowledge cutoff: 2024-06\nCurrent date: ");
    write!(&mut prompt, "{year:04}-{month:02}-{day:02}")
        .map_err(|_| Refusal::DecodeRefused)?;
    prompt.push_str("\n\nReasoning: ");
    let reasoning = match request.reasoning_effort {
        Some(value) if value.is("low") => "low",
        Some(value) if value.is("high") => "high",
        _ => "medium",
    };
    prompt.push_str(reasoning);
    prompt.push_str("\n\n# Valid channels: analysis, commentary, final. Channel must be included for every message.<|end|>");

    let messages = request.messages.iter().flatten();
    prompt.push_str("<|start|>developer<|message|><|end|>");
    let mut has_user = false;
    for message in messages {
        match message.role {
            Role::User => {
                has_user = true;
                prompt.push_str("<|start|>user<|message|>");
                for character in message.content.chars() {
                    prompt.push(character);
                }
                prompt.push_str("<|end|>");
            }
            Role::Assistant => {
                prompt
                    .push_str("<|start|>assistant<|channel|>final<|message|>");
                for character in message.content.chars() {
                    prompt.push(character);
                }
                prompt.push_str("<|end|>");
            }
            Role::System => {
                prompt.push_str("<|start|>system<|message|>");
                for character in message.content.chars() {
                    prompt.push(character);
                }
                prompt.push_str("<|end|>");
            }
            Role::Developer => {
                prompt.push_str("<|start|>developer<|message|>");
                for character in message.content.chars() {
                    prompt.push(character);
                }
                prompt.push_str("<|end|>");
            }
        }
    }
    if !has_user {
        return Err(Refusal::EmptyConversation);
    }
    prompt.push_str("<|start|>assistant");
    Ok(prompt)
}

/// Converts days since 1970-01-01 to a Gregorian civil date.
fn civil_from_unix_days(days: u64) -> (u64, u64, u64) {
    // Hinnant's 400-year era decomposition, on nonnegative Unix days.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    year += u64::from(month <= 2);
    (year, month, day)
}

/// Decodes one parsed request against the checkpoint this container holds.
pub fn infer(
    request: &Chat<'_, MESSAGES>,
    unix_seconds: u64,
) -> core::result::Result<Output, Refusal> {
    if !request.model.is(MODEL) {
        return Err(Refusal::UnknownModel);
    }
    let placement = checkpoint::held().ok_or(Refusal::CheckpointAbsent)?;
    let prompt = conversation(request, unix_seconds)?;
    let tokens = placement
        .tokenizer
        .encode(&prompt)
        .ok_or(Refusal::UnencodablePrompt)?;
    if tokens.is_empty() {
        return Err(Refusal::EmptyConversation);
    }
    let limit = request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
    if tokens.len().saturating_add(limit) > placement.context {
        return Err(Refusal::ContextExceeded);
    }
    if limit == 0 {
        return Ok(Output {
            content: String::new(),
            deltas: Vec::new(),
            prompt_tokens: tokens.len(),
            cached_prompt_tokens: 0,
            prompt_token_ids: tokens,
            completion_tokens: 0,
            finish: Finish::Length,
            token_ids: Vec::new(),
            samples: Vec::new(),
        });
    }
    let (produced, finish, samples, cached_prompt_tokens) = match &placement.model {
        checkpoint::ResidentModel::Stages(model) =>
            stage_model::generate(model, &tokens, limit, placement.context,
                request.logprobs.then_some(request.top_logprobs)),
        checkpoint::ResidentModel::Portable(model) => {
            let mut math = Portable;
            model::generate(&mut math, model, &tokens, limit, placement.context)
                .map(|(tokens, finish)| (tokens, finish, Vec::new(), 0))
        }
    }.ok_or(Refusal::DecodeRefused)?;
    let deltas = placement
        .tokenizer
        .final_deltas(&produced)
        .ok_or(Refusal::UndecodableCompletion)?;
    Ok(Output {
        content: deltas.concat(),
        prompt_tokens: tokens.len(),
        cached_prompt_tokens,
        prompt_token_ids: tokens,
        completion_tokens: produced.len(),
        deltas,
        finish,
        token_ids: produced,
        samples,
    })
}

/// Decodes one parsed request from bounded checkpoint windows.
pub async fn infer_streamed(
    request: &Chat<'_, MESSAGES>,
    unix_seconds: u64,
) -> core::result::Result<Output, Refusal> {
    if !request.model.is(MODEL) {
        return Err(Refusal::UnknownModel);
    }
    let placement = checkpoint::streamed().ok_or(Refusal::CheckpointAbsent)?;
    let prompt = conversation(request, unix_seconds)?;
    let tokens = placement.tokenizer.encode(&prompt).ok_or(Refusal::UnencodablePrompt)?;
    if tokens.is_empty() {
        return Err(Refusal::EmptyConversation);
    }
    let limit = request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
    if tokens.len().saturating_add(limit) > placement.context {
        return Err(Refusal::ContextExceeded);
    }
    if limit == 0 {
        return Ok(Output {
            content: String::new(), deltas: Vec::new(),
            prompt_tokens: tokens.len(), cached_prompt_tokens: 0,
            prompt_token_ids: tokens, completion_tokens: 0,
            finish: Finish::Length, token_ids: Vec::new(),
            samples: Vec::new(),
        });
    }
    let mut math = Portable;
    let (produced, finish) = model::generate_streamed(
        &mut math, &placement.inventory, &placement.final_norm,
        &tokens, limit, placement.context,
    ).await.ok_or(Refusal::DecodeRefused)?;
    let deltas = placement.tokenizer.final_deltas(&produced)
        .ok_or(Refusal::UndecodableCompletion)?;
    Ok(Output {
        content: deltas.concat(), prompt_tokens: tokens.len(),
        cached_prompt_tokens: 0, prompt_token_ids: tokens,
        completion_tokens: produced.len(), deltas, finish, token_ids: produced,
        samples: Vec::new(),
    })
}
