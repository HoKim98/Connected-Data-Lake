#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![feature(core_float_math)]
#![no_std]

extern crate alloc;

#[path = "../../llama-3.1-8b-instruct/src/config.rs"]
pub mod config;
#[path = "../../llama-3.1-8b-instruct/src/consts.rs"]
pub mod consts;
#[path = "../../llama-3.1-8b-instruct/src/model.rs"]
pub mod model;

// serving_chat.py:303,320·serving_completions.py:114 engine.generate
// CPU: HTTP·토큰화·응답. 텐서 호출의 RNGD 명령·원문은 model.rs·layer.rs 등.
::cdl_model_ai_inference::serve! {
    model = model::LlamaForCausalLM,
    template = ::cdl_model_ai_inference::template::Llama3,
    name = "furiosa-ai/Meta-Llama-3.1-8B-Instruct-FP8-dynamic",
    checkpoint = "/mnt/build/models/furiosa-ai/Meta-Llama-3.1-8B-Instruct-FP8-dynamic",
}
