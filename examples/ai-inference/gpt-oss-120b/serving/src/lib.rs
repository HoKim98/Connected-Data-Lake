//! The GPT-OSS-120B decoder stages with placement requests at their call sites.
#![no_std]

#[path = "../../guest/src/serving.rs"]
pub mod model;

use polyasm::property::{Accelerator, arch, marker};

/// Runs stage `stage` over its operand words with the accelerator request on
/// the call: 0 first, 1 mid, 2 last, 3 full attention, 4 sliding-window
/// attention, 5 random sampling, 6 greedy sampling.
pub fn invoke(stage: u32, words: *const u64) {
    match stage {
        0 => marker::<Accelerator, arch::Npu, _>(model::first_tokenwise)(words),
        1 => marker::<Accelerator, arch::Npu, _>(model::mid_tokenwise_moe)(words),
        2 => marker::<Accelerator, arch::Npu, _>(model::last_tokenwise_moe_with_lm_head)(words),
        3 => marker::<Accelerator, arch::Npu, _>(model::full_attention)(words),
        4 => marker::<Accelerator, arch::Npu, _>(model::sliding_window_attention)(words),
        5 => marker::<Accelerator, arch::Npu, _>(model::random_sample)(words),
        6 => marker::<Accelerator, arch::Npu, _>(model::greedy_sample)(words),
        _ => {}
    }
}
