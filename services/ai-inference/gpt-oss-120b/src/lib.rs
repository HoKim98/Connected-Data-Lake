//! GPT-OSS-120B, `transformers`' `GptOssForCausalLM`, served at
//! `POST /v1/chat/completions` through the Harmony template.
//!
//! [`config`] and [`model`] carry the reference `configuration_gpt_oss` and
//! `modeling_gpt_oss` in their own structure, and [`consts`] the literals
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

::cdl_model_ai_inference::serve! {
    model = model::GptOssForCausalLM,
    template = ::cdl_model_ai_inference::template::Harmony,
    name = "furiosa-ai/gpt-oss-120b",
    checkpoint = "/mnt/build/models/furiosa-ai/gpt-oss-120b",
}
