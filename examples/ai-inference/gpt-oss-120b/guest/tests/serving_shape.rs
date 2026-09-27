//! What the served exchange is, read off the pieces the record composes.
//!
//! The record itself imports the host interface a gateway supplies, so a test
//! binary cannot enter it. Everything it composes is public: the request
//! reader of the protocol crate, the prompt one conversation reaches the
//! decoder as, the refusal table every failure answers from, and the two
//! writers the answer is rendered with. Each is driven here over the bodies a
//! client sends.

use gpt_oss_120b_guest::{
    consts::{
        BAD_REQUEST, INTERNAL_ERROR, MODEL, NOT_FOUND, SERVICE_UNAVAILABLE,
        TOO_LARGE, UNAVAILABLE,
    },
    engine::{self, Refusal},
    placement,
};
use wasm_direct_service_ai_inference_protocol::{
    request::Chat,
    response::{Completion, Finish},
    stream::{Chunk, Delta},
};

/// The capacity the record reads a conversation at.
const MESSAGES: usize = 32;

#[test]
fn one_conversation_reaches_the_decoder_in_published_harmony_format() {
    let body = r#"{"model":"furiosa-ai/gpt-oss-120b","messages":[{"role":"system","content":"brief"},{"role":"user","content":"한글 😀"}],"max_tokens":8}"#;
    let request = Chat::<MESSAGES>::parse(body).expect("the body parses");
    assert!(
        request.model.is(MODEL),
        "the body names this endpoint's model"
    );
    assert_eq!(request.max_tokens, Some(8));
    assert_eq!(
        engine::conversation(&request, 1_779_840_000).unwrap(),
        "<|start|>system<|message|>You are ChatGPT, a large language model trained by OpenAI.\nKnowledge cutoff: 2024-06\nCurrent date: 2026-05-27\n\nReasoning: medium\n\n# Valid channels: analysis, commentary, final. Channel must be included for every message.<|end|><|start|>developer<|message|># Instructions\n\nbrief\n\n<|end|><|start|>user<|message|>한글 😀<|end|><|start|>assistant",
        "the prompt follows the cached official text-only Jinja branch",
    );
}

#[test]
fn published_harmony_template_preserves_history_and_utc_calendar() {
    let body = r#"{"model":"furiosa-ai/gpt-oss-120b","messages":[{"role":"developer","content":"safe"},{"role":"user","content":"Question"},{"role":"assistant","content":"Answer"},{"role":"user","content":"Again"}]}"#;
    let request = Chat::<MESSAGES>::parse(body).unwrap();
    let prompt = engine::conversation(&request, 1_779_840_000).unwrap();
    assert!(prompt.contains("Current date: 2026-05-27\n\nReasoning: medium"));
    assert!(prompt.contains(
        "<|start|>developer<|message|># Instructions\n\nsafe\n\n<|end|>"
    ));
    assert!(prompt.ends_with("<|start|>user<|message|>Question<|end|><|start|>assistant<|channel|>final<|message|>Answer<|end|><|start|>user<|message|>Again<|end|><|start|>assistant"));

    for (seconds, date) in [
        (0, "1970-01-01"),
        (951_782_400, "2000-02-29"),
        (1_709_164_800, "2024-02-29"),
        (1_798_761_600, "2027-01-01"),
    ] {
        let prompt = engine::conversation(&request, seconds).unwrap();
        assert!(
            prompt.contains(&format!("Current date: {date}\n")),
            "{seconds}: {prompt}"
        );
    }
}

#[test]
fn later_system_or_developer_instructions_are_rejected_explicitly() {
    for role in ["system", "developer"] {
        let body = format!(
            r#"{{"model":"furiosa-ai/gpt-oss-120b","messages":[{{"role":"user","content":"Question"}},{{"role":"{role}","content":"silent"}}]}}"#
        );
        let request = Chat::<MESSAGES>::parse(&body).unwrap();
        assert_eq!(
            engine::conversation(&request, 0).err(),
            Some(Refusal::UnsupportedConversation)
        );
    }
}

#[test]
fn a_request_this_container_cannot_answer_is_a_refusal_with_a_status() {
    let body = r#"{"model":"furiosa-ai/gpt-oss-120b","messages":[{"role":"user","content":"hi"}]}"#;
    let request = Chat::<MESSAGES>::parse(body).expect("the body parses");
    assert_eq!(
        engine::infer(&request, 0).err(),
        Some(Refusal::CheckpointAbsent),
        "a container holding no checkpoint refuses rather than decoding",
    );
    let other = r#"{"model":"gpt-oss-20b","messages":[{"role":"user","content":"hi"}]}"#;
    let other = Chat::<MESSAGES>::parse(other).expect("the body parses");
    assert_eq!(engine::infer(&other, 0).err(), Some(Refusal::UnknownModel));
}

#[test]
fn production_http_enters_host_installed_rngd_placement() {
    assert_eq!(placement::require_rngd(), Ok(()));
}

#[test]
fn every_refusal_carries_its_status_family_and_sentence() {
    for (refusal, status, kind) in [
        (Refusal::CheckpointAbsent, UNAVAILABLE, SERVICE_UNAVAILABLE),
        (
            Refusal::CheckpointRejected,
            UNAVAILABLE,
            SERVICE_UNAVAILABLE,
        ),
        (
            Refusal::RngdPlacementUnavailable,
            UNAVAILABLE,
            SERVICE_UNAVAILABLE,
        ),
        (Refusal::UnknownModel, NOT_FOUND, "model_not_found"),
        (
            Refusal::EmptyConversation,
            BAD_REQUEST,
            "invalid_request_error",
        ),
        (
            Refusal::UnsupportedConversation,
            BAD_REQUEST,
            "invalid_request_error",
        ),
        (
            Refusal::UnencodablePrompt,
            BAD_REQUEST,
            "invalid_request_error",
        ),
        (Refusal::ContextExceeded, TOO_LARGE, "invalid_request_error"),
        (Refusal::DecodeRefused, INTERNAL_ERROR, "server_error"),
        (
            Refusal::UndecodableCompletion,
            INTERNAL_ERROR,
            "server_error",
        ),
    ] {
        assert_eq!(refusal.status(), status, "{refusal:?} answers a status");
        assert_eq!(refusal.kind(), kind, "{refusal:?} names a family");
        assert!(
            refusal.message().ends_with('.'),
            "{refusal:?} states a sentence: {}",
            refusal.message(),
        );
    }
}

#[test]
fn the_whole_answer_is_the_openai_completion_shape() {
    let mut body = String::new();
    Completion {
        id: "chatcmpl-0123456789abcdef",
        created: 42,
        model: MODEL,
        content: "hello",
        finish: Finish::Stop,
        prompt_tokens: 7,
        completion_tokens: 1,
    }
    .write_json(&mut body)
    .expect("the completion writes");
    assert_eq!(
        body,
        "{\"id\":\"chatcmpl-0123456789abcdef\",\"object\":\"chat.completion\",\"created\":42,\"model\":\"furiosa-ai/gpt-oss-120b\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"hello\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":1,\"total_tokens\":8}}",
    );
}

#[test]
fn the_streamed_answer_is_one_event_per_generated_token() {
    let deltas = ["he", "llo"];
    let mut stream = String::new();
    let mut events = vec![Delta::Role];
    for delta in &deltas {
        events.push(Delta::Content(delta));
    }
    events.push(Delta::Finish(Finish::Length));
    for delta in events {
        Chunk {
            id: "chatcmpl-0",
            created: 1,
            model: MODEL,
            delta,
        }
        .write_event(&mut stream)
        .expect("the chunk writes");
    }
    stream
        .push_str(wasm_direct_service_ai_inference_protocol::consts::SSE_DONE);
    assert_eq!(
        stream.matches("data: ").count(),
        deltas.len() + 3,
        "one role event, one event per token, one finish event, one close",
    );
    assert!(stream.contains("\"content\":\"he\""));
    assert!(stream.contains("\"content\":\"llo\""));
    assert!(stream.contains("\"finish_reason\":\"length\""));
    assert!(stream.ends_with("data: [DONE]\n\n"));
}
