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

// 원문 furiosa_llm/server/serving_completions.py:114, serving_chat.py:303,320의 engine.generate 진입.
// CPU: HTTP·토큰화·응답; 모델 텐서 호출의 RNGD 명령과 원문 좌표는 model.rs 및 공유 layer/rotary/fp8.rs.
::cdl_model_ai_inference::serve! {
    model = model::LlamaForCausalLM,
    template = ::cdl_model_ai_inference::template::Llama3,
    name = "furiosa-ai/Meta-Llama-3.1-8B-Instruct-FP8-dynamic",
    checkpoint = "/mnt/build/models/furiosa-ai/Meta-Llama-3.1-8B-Instruct-FP8-dynamic",
}
