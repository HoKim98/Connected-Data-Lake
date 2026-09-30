#![no_std]

use polyasm::property::{Accelerator, arch, marker};

mod model;

/// Stage placement changes the call request while preserving its portable body.
#[unsafe(no_mangle)]
pub fn invoke(stage: u32, words: *const u64) {
    match stage {
        0 => marker::<Accelerator, arch::Npu, _>(model::gpt_first_tokenwise)(words),
        1 => marker::<Accelerator, arch::Npu, _>(model::gpt_mid_tokenwise_moe)(words),
        2 => marker::<Accelerator, arch::Npu, _>(model::gpt_last_tokenwise_moe)(words),
        3 => marker::<Accelerator, arch::Npu, _>(model::gpt_attention)(words),
        4 => marker::<Accelerator, arch::Npu, _>(model::gpt_random_sample)(words),
        5 => marker::<Accelerator, arch::Npu, _>(model::gpt_greedy_sample)(words),
        _ => {},
    }
}
