//! Qwen2.5-0.5B-Instruct, `furiosa.models.language.architecture.qwen2`'s
//! `Qwen2ForCausalLM`, served at `POST /v1/completions` and
//! `POST /v1/chat/completions` through the ChatML template.
//!
//! [`config`] and [`model`] carry the reference `Qwen2Config` and the
//! Furiosa `qwen2` definition in their own structure, and [`consts`] the
//! literals they name. The one `serve!` invocation below registers the
//! crate's single exposure: the HTTP handler `cdl_model_ai_inference`
//! writes around [`model::Qwen2ForCausalLM`].

#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![feature(core_float_math)]
#![no_std]

extern crate alloc;

pub mod config;
pub mod consts;
pub mod model;

// 원문 furiosa_llm/server/serving_completions.py:114, serving_chat.py:303,320의 engine.generate 진입.
// CPU: HTTP·토큰화·응답; 모델 텐서 호출의 RNGD 명령과 원문 좌표는 model.rs 및 공유 layer/rotary/fp8.rs.
::cdl_model_ai_inference::serve! {
    model = model::Qwen2ForCausalLM,
    template = ::cdl_model_ai_inference::template::ChatMl {
        system: consts::SYSTEM,
    },
    name = "furiosa-ai/Qwen2.5-0.5B-Instruct",
    checkpoint = "/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct",
}
