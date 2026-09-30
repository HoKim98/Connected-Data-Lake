//! Portable decoder stages with placement requests at their call sites.
#![no_std]

#[path = "../../guest/src/serving.rs"]
pub mod model;

use polyasm::property::{Accelerator, arch, marker};

#[unsafe(no_mangle)]
pub fn invoke(stage: u32, words: *const u64) {
    match stage {
        0 => marker::<Accelerator, arch::Npu, _>(model::first_tokenwise)(words),
        1 => marker::<Accelerator, arch::Npu, _>(model::mid_tokenwise)(words),
        2 => marker::<Accelerator, arch::Npu, _>(model::last_tokenwise)(words),
        3 => marker::<Accelerator, arch::Npu, _>(model::full_attention)(words),
        4 => marker::<Accelerator, arch::Npu, _>(model::greedy_sample)(words),
        5 => marker::<Accelerator, arch::Npu, _>(model::first_tokenwise_separate)(words),
        6 => marker::<Accelerator, arch::Npu, _>(model::mid_tokenwise_separate)(words),
        7 => marker::<Accelerator, arch::Npu, _>(model::last_tokenwise_separate)(words),
        8 => marker::<Accelerator, arch::Npu, _>(model::prefill_attention)(words),
        9 => marker::<Accelerator, arch::Npu, _>(model::decode_attention)(words),
        _ => {}
    }
}
