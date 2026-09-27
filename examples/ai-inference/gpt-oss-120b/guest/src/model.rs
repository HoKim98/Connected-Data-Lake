//! Bind the placed GPT-OSS-120B checkpoint tensors to the decoder and the
//! sampling math.
//!
//! The decoder answers one logit vector per token and holds no policy about
//! which token that vector names. [`generate`] is where the two meet: it
//! consumes the prompt, then selects with
//! `wasm_direct_core::math::sampling::argmax` and feeds the selection back
//! until the bound is reached or the vocabulary names the token a completion
//! ends on. Sampling stays in `wasm_direct_core::math`, so the guest holds
//! the binding and not the arithmetic.

use alloc::vec::Vec;

use wasm_direct_core::math::{decoder::Math, sampling::argmax};
use wasm_direct_service_ai_inference_protocol::response::Finish;

use crate::{
    checkpoint::assets::Inventory,
    decoder::{Decode, Model},
    tokenizer::OfficialTokenizer,
};

/// Consumes `prompt` and generates up to `limit` tokens.
///
/// The produced tokens exclude the token the completion ends on: a stop
/// token is what [`Finish::Stop`] states, not text the answer carries. A run
/// that reaches `limit` answers [`Finish::Length`].
pub fn generate<M: Math>(
    math: &mut M,
    model: &Model<'_>,
    prompt: &[usize],
    limit: usize,
    context: usize,
) -> Option<(Vec<usize>, Finish)> {
    let mut decode = Decode::new(context);
    let (last, prefix) = prompt.split_last()?;
    for token in prefix {
        decode.step(math, model, *token)?;
    }
    let mut token = *last;
    let mut produced = Vec::new();
    let mut finish = Finish::Length;
    while produced.len() < limit {
        let logits = decode.step(math, model, token)?;
        // The checkpoint pads its output head to 201,088 rows, while the
        // published tokenizer defines 200,019 IDs. A padded row cannot be
        // decoded into a completion token.
        let next = argmax(logits.get(..OfficialTokenizer::token_count())?)?;
        if OfficialTokenizer::is_stop(next) {
            finish = Finish::Stop;
            break;
        }
        produced.push(next);
        token = next;
    }
    Some((produced, finish))
}

/// Generates from bounded checkpoint windows in the published token order.
pub async fn generate_streamed<M: Math>(
    math: &mut M,
    inventory: &Inventory,
    final_norm: &[f32],
    prompt: &[usize],
    limit: usize,
    context: usize,
) -> Option<(Vec<usize>, Finish)> {
    let requested = prompt.len().checked_add(limit)?;
    if requested > context {
        return None;
    }
    let mut decode = Decode::new(requested);
    let (last, prefix) = prompt.split_last()?;
    for token in prefix {
        decode
            .step_streamed(math, inventory, final_norm, *token, false)
            .await?;
    }
    let mut token = *last;
    let mut produced = Vec::new();
    let mut finish = Finish::Length;
    while produced.len() < limit {
        let next = decode
            .step_streamed(math, inventory, final_norm, token, true)
            .await??;
        if OfficialTokenizer::is_stop(next) {
            finish = Finish::Stop;
            break;
        }
        produced.push(next);
        token = next;
    }
    Some((produced, finish))
}
