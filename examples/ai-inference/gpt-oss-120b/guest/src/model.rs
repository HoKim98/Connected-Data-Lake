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

use polyasm::property::{Accelerator, arch, marker};
use wasm_direct_core::math::{decoder::Math, elementary::Portable};
use wasm_direct_service_ai_inference_protocol::response::Finish;

use crate::{
    checkpoint::assets::Inventory,
    decoder::{Decode, Model},
    tokenizer::OfficialTokenizer,
};

/// Runs one loaded GPT model token through embedding, all MoE layers,
/// attention KV updates, and the output head. Logits stay in `state`.
#[inline(never)]
pub fn forward_logits<M: Math>(
    math: &mut M,
    model: &Model<'_>,
    state: &mut Decode,
    token: usize,
) -> Option<()> {
    state.forward_logits(math, model, token)
}

/// One hardware-neutral decode step updates KV/logits and selects a token.
#[inline(never)]
pub fn decode_step<M: Math>(
    math: &mut M,
    model: &Model<'_>,
    state: &mut Decode,
    token: usize,
) -> Option<usize> {
    forward_logits(math, model, state, token)?;
    state.select_token()
}

/// The placement request decorates the call value, leaving decode math portable.
#[inline(never)]
pub fn requested_decode_step<M: Math>(
    math: &mut M,
    model: &Model<'_>,
    state: &mut Decode,
    token: usize,
) -> Option<usize> {
    marker::<Accelerator, arch::Npu, _>(decode_step::<M>)(math, model, state, token)
}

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
        let next = requested_decode_step(math, model, &mut decode, token)?;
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
        decode
            .step_streamed(math, inventory, final_norm, token, true)
            .await?;
        let next = decode.select_token()?;
        if OfficialTokenizer::is_stop(next) {
            finish = Finish::Stop;
            break;
        }
        produced.push(next);
        token = next;
    }
    Some((produced, finish))
}
