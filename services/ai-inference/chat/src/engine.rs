//! Core-builtin asset loading and conversion around shared inference math.

use crate::{consts::*, model};
use alloc::{string::String, vec, vec::Vec};
use dynmodel::{
    chat::Qwen3,
    consts::{QWEN_GENERATION_CAPACITY, QWEN_SMALL_VOCABULARY, QWEN_STOP_TOKEN},
    encode::{Encoder, Policy, Workspace},
};
use wasm_direct_core::{
    error::{Error, ErrorKind},
    fs,
    math::consts::*,
    path::Path,
    result::Result,
};
use wasm_direct_service_ai_inference_protocol::{
    prompt, request::Chat, response::Finish,
};

pub struct Output {
    pub content: String,
    pub prompt_tokens: usize,
    pub completion_tokens: usize,
    pub finish: Finish,
}

fn invalid() -> Error {
    Error::from_kind(ErrorKind::InvalidData)
}

pub async fn infer(
    request: &Chat<'_, MESSAGES>,
    directory: &Path,
) -> Result<Output> {
    if !request.model.is(MODEL)
        || request
            .max_tokens
            .is_some_and(|limit| limit > QWEN_GENERATION_CAPACITY)
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let directory = directory.to_path_buf();
    let vocabulary_bytes = fs::read(&directory.join(VOCABULARY)).await?;
    let vocabulary_text =
        core::str::from_utf8(&vocabulary_bytes).map_err(|_| invalid())?;
    let vocabulary = dynmodel::vocabulary::Vocabulary::new(
        vocabulary_text,
        vec![None; QWEN_SMALL_VOCABULARY],
    )
    .ok_or_else(invalid)?;
    let reverse = vocabulary
        .index(vec![None; vocabulary.len()])
        .ok_or_else(invalid)?;
    let merges_bytes = fs::read(&directory.join(MERGES)).await?;
    let merges_text =
        core::str::from_utf8(&merges_bytes).map_err(|_| invalid())?;
    let merges = dynmodel::merges::Merges::new(merges_text)
        .and_then(|merges| {
            merges.index(vec![None; merges_text.lines().count()])
        })
        .ok_or_else(invalid)?;
    let categories_bytes = fs::read(&directory.join(CATEGORIES)).await?;
    let categories_text =
        core::str::from_utf8(&categories_bytes).map_err(|_| invalid())?;
    let categories = dynmodel::unicode::Categories::new(
        categories_text,
        vec![None; categories_text.lines().count()],
    )
    .ok_or_else(invalid)?;
    let mut decoded = vec![U32_ZERO as u8; REQUEST_BYTES];
    let mut text = vec![U32_ZERO as u8; REQUEST_BYTES];
    let mut spans = vec![None; REQUEST_BYTES];
    let mut token_slots = [None; PROMPT_TOKENS];
    let mut encoder = Encoder::new(
        Workspace {
            text: &mut text,
            merges: &mut spans,
            tokens: &mut token_slots,
        },
        Policy {
            classify: |value| categories.classify(value),
            rank: |left: &[u8], right: &[u8]| merges.rank(left, right),
            vocabulary: |piece: &[u8]| reverse.find(piece),
        },
    );
    let template: Qwen3 = Qwen3 {
        thinking: Some(false),
        tokens: None,
    };
    prompt::qwen3(request, &template, &mut decoded, |part| encoder.push(part))
        .ok_or_else(invalid)?;
    let tokens: Vec<_> = encoder
        .finish()
        .ok_or_else(invalid)?
        .iter()
        .flatten()
        .copied()
        .collect();
    let limit = request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
    let generated = if limit == ZERO {
        [None; QWEN_GENERATION_CAPACITY]
    } else {
        let weights = fs::read(&directory.join(WEIGHTS)).await?;
        model::generate::<QWEN_GENERATION_CAPACITY>(&weights, &tokens, limit)
            .ok_or_else(invalid)?
    };
    let mut content = Vec::new();
    let mut piece_bytes = vec![U32_ZERO as u8; TOKEN_BYTES];
    let mut completion_tokens = ZERO;
    let mut finish = Finish::Length;
    for token in generated.into_iter().flatten() {
        completion_tokens += ONE;
        if token == QWEN_STOP_TOKEN {
            finish = Finish::Stop;
            break;
        }
        match token {
            dynmodel::consts::QWEN_THINK_START => content.extend_from_slice(
                dynmodel::consts::QWEN_THINK_OPEN.as_bytes(),
            ),
            dynmodel::consts::QWEN_THINK_END => content.extend_from_slice(
                dynmodel::consts::QWEN_THINK_CLOSE.as_bytes(),
            ),
            _ => content.extend_from_slice(
                vocabulary
                    .get(token)
                    .and_then(|piece| piece.decode_into(&mut piece_bytes))
                    .ok_or_else(invalid)?,
            ),
        }
    }
    Ok(Output {
        content: String::from_utf8_lossy(&content).into_owned(),
        prompt_tokens: tokens.len(),
        completion_tokens,
        finish,
    })
}
