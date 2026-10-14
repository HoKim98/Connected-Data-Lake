//! GPT-OSS-20B of the Furiosa 2026.3 checkpoint, Furiosa's patched
//! `GptOssForCausalLM`, served at `POST /v1/chat/completions` through the
//! Harmony template.
//!
//! [`config`] and [`model`] carry the published checkpoint configuration and
//! `furiosa.models.language.architecture.gpt_oss`, and [`consts`] the literals
//! they name. The one `serve!` invocation below registers the crate's single
//! exposure: the HTTP handler `cdl_model_ai_inference` writes around
//! [`model::GptOssForCausalLM`]. The `serving_*.py` coordinates below name
//! files of `furiosa_llm/server/`.

#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![feature(core_float_math)]
#![no_std]

extern crate alloc;

pub mod config;
pub mod consts;
pub mod model;

// serving_chat.py:303,320·serving_completions.py:114 engine.generate
// CPU: HTTP·토큰화·응답. 텐서 호출의 RNGD 명령·원문은 model.rs·layer.rs 등.
::cdl_model_ai_inference::serve! {
    model = model::GptOssForCausalLM,
    template = ::cdl_model_ai_inference::template::Harmony,
    name = "furiosa-ai/gpt-oss-20b-v2026.3",
    checkpoint = "/mnt/build/models/furiosa-ai/gpt-oss-20b-v2026.3",
}
