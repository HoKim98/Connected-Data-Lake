//! GPT-OSS-120B, Furiosa's patched `GptOssForCausalLM`, served at
//! `POST /v1/chat/completions` through the Harmony template.
//!
//! [`config`] and [`model`] carry the published checkpoint configuration and
//! `furiosa.models.language.architecture.gpt_oss`, and [`consts`] the literals
//! they name. The one `serve!` invocation below registers the crate's single
//! exposure: the HTTP handler `cdl_model_ai_inference` writes around
//! [`model::GptOssForCausalLM`].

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
    model = model::GptOssForCausalLM,
    template = ::cdl_model_ai_inference::template::Harmony,
    name = "furiosa-ai/gpt-oss-120b",
    checkpoint = "/mnt/build/models/furiosa-ai/gpt-oss-120b",
}
