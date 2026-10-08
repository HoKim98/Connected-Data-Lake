//! Bind Qwen3 checkpoint tensors to the shared decoder and sampling math.

use alloc::{vec, vec::Vec};

use dynmodel::consts::{
    QWEN_RMS_EPSILON, QWEN_ROPE_BASE, QWEN_SMALL_HEAD, QWEN_SMALL_HIDDEN,
    QWEN_SMALL_KEYS, QWEN_SMALL_LAYERS, QWEN_SMALL_QUERIES,
    QWEN_SMALL_VOCABULARY, QWEN_SMALL_WIDTH, QWEN_STOP_TOKEN,
};
use wasm_direct_core::math::{self, consts::*, elementary::Portable};

/// Binds the Qwen3 checkpoint `bytes` to the shared decoder and decodes
/// greedily from `prompt`, at most `limit` tokens.
pub fn generate<const CAPACITY: usize>(
    bytes: &[u8],
    prompt: &[usize],
    limit: usize,
) -> Option<[Option<usize>; CAPACITY]> {
    let mut source = dynmodel::safetensors::Safetensors::new(bytes)?
        .index::<{ dynmodel::consts::EXAMPLE_TENSOR_CAPACITY }, MATRIX_RANK>(
    )?;
    let embedding =
        source.tensor::<MATRIX_RANK>(dynmodel::consts::QWEN_EMBEDDING)?;
    let head = source.tensor::<MATRIX_RANK>(dynmodel::consts::QWEN_OUTPUT_HEAD);
    if embedding.dimensions() != &[QWEN_SMALL_VOCABULARY, QWEN_SMALL_WIDTH]
        || head
            .as_ref()
            .is_some_and(|head| head.dimensions() != embedding.dimensions())
    {
        return None;
    }
    let head = head
        .as_ref()
        .map_or(embedding.weights(), |head| head.weights());
    let norm = source.tensor::<ONE>(dynmodel::consts::QWEN_FINAL_NORM)?;
    if norm.dimensions() != &[QWEN_SMALL_WIDTH] {
        return None;
    }
    let mut final_norm = [F32_ZERO; QWEN_SMALL_WIDTH];
    norm.weights().decode_into(&mut final_norm)?;
    let mut layers = Vec::new();
    for index in ZERO..QWEN_SMALL_LAYERS {
        layers.push(dynmodel::qwen3::layer::<
            QWEN_SMALL_WIDTH,
            QWEN_SMALL_HIDDEN,
            QWEN_SMALL_QUERIES,
            QWEN_SMALL_KEYS,
            QWEN_SMALL_HEAD,
            { dynmodel::consts::MODEL_NAME_BYTES },
            _,
        >(&mut source, index)?);
    }
    let blocks: Vec<_> = layers
        .iter()
        .map(|layer| layer.block())
        .collect::<Option<_>>()?;
    let empty = math::attention::KeyValue {
        key: [[F32_ZERO; QWEN_SMALL_HEAD]; QWEN_SMALL_KEYS],
        value: [[F32_ZERO; QWEN_SMALL_HEAD]; QWEN_SMALL_KEYS],
    };
    let capacity = prompt.len().checked_add(limit)?;
    let mut caches: Vec<_> = (ZERO..QWEN_SMALL_LAYERS)
        .map(|_| math::attention::KvCache::new(vec![empty; capacity]))
        .collect();
    math::sampling::greedy::<QWEN_SMALL_VOCABULARY, CAPACITY>(
        prompt,
        limit,
        Some(QWEN_STOP_TOKEN),
        |token| {
            math::block::Block::token::<
                QWEN_SMALL_VOCABULARY,
                QUANT_BLOCK_ELEMENTS,
                _,
                _,
                _,
                _,
            >(
                &blocks,
                embedding.weights(),
                head,
                Some(&final_norm),
                token,
                &mut caches,
                QWEN_RMS_EPSILON,
                QWEN_ROPE_BASE,
                &mut Portable,
            )
        },
    )
}
