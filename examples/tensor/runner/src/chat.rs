//! Text-chat tokenization against caller-supplied Qwen3 tokenizer assets.
#![no_std]
extern crate alloc;

use alloc::{vec, vec::Vec};
use dynmodel::{
    chat::Qwen3,
    encode::{Encoder, Policy, Workspace},
};
use wasm_direct_service_ai_inference_protocol::{prompt, request::Chat};

#[test]
fn chat_template_and_byte_pair_ids_match_model_vocabulary() {
    let vocabulary_text =
        include_str!(concat!(env!("QWEN_TOKENIZER_DIR"), "/vocab.json"));
    let merges_text =
        include_str!(concat!(env!("QWEN_TOKENIZER_DIR"), "/merges.txt"));
    let categories_text = include_str!(concat!(
        env!("QWEN_TOKENIZER_DIR"),
        "/DerivedGeneralCategory.txt"
    ));
    let vocabulary = dynmodel::vocabulary::Vocabulary::new(
        vocabulary_text,
        vec![None; 151936],
    )
    .unwrap();
    let vocabulary = vocabulary.index(vec![None; vocabulary.len()]).unwrap();
    let merges = dynmodel::merges::Merges::new(merges_text)
        .unwrap()
        .index(vec![None; merges_text.lines().count()])
        .unwrap();
    let categories = dynmodel::unicode::Categories::new(
        categories_text,
        vec![None; categories_text.lines().count()],
    )
    .unwrap();
    let request = Chat::<4>::parse(r#"{"model":"Qwen/Qwen3-0.6B","messages":[{"role":"user","content":"Hello, world!"}]}"#).unwrap();
    let template: Qwen3 = Qwen3 {
        thinking: Some(false),
        tokens: None,
    };
    let mut decoded = [0; 128];
    let mut text = [0; 512];
    let mut spans = [const { None }; 512];
    let mut tokens = [None; 64];
    let mut encoder = Encoder::new(
        Workspace {
            text: &mut text,
            merges: &mut spans,
            tokens: &mut tokens,
        },
        Policy {
            classify: |value| categories.classify(value),
            rank: |left: &[u8], right: &[u8]| merges.rank(left, right),
            vocabulary: |piece: &[u8]| vocabulary.find(piece),
        },
    );
    prompt::qwen3(&request, &template, &mut decoded, |part| encoder.push(part))
        .unwrap();
    let actual: Vec<_> = encoder
        .finish()
        .unwrap()
        .iter()
        .flatten()
        .copied()
        .collect();
    assert_eq!(
        actual,
        [
            151644, 872, 198, 9707, 11, 1879, 0, 151645, 198, 151644, 77091,
            198, 151667, 271, 151668, 271
        ]
    );
}
