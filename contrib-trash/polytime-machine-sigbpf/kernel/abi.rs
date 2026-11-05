// SPDX-License-Identifier: GPL-2.0-or-later
//! Fixed BPF operation layout shared with the module BTF builder.

use crate::types::{Rule, MAX_RULES};

pub type Step = unsafe extern "C" fn(u64, u64, u64, u64, u64) -> u64;

#[repr(C)]
pub struct Frame {
    pub words: [u64; 256],
}

pub type FrameStep = unsafe extern "C" fn(*mut Frame) -> u64;

#[repr(C)]
pub struct Operations {
    pub hold: Step,
    pub paired: Step,
    pub channel: u32,
    pub reserved: u32,
    pub transition: Step,
    pub rule_count: u32,
    pub rule_reserved: u32,
    pub rules: [Rule; MAX_RULES],
    pub frame: FrameStep,
    pub meaning: u64,
    pub frame_words: u32,
    pub frame_reserved: u32,
    pub meaning_bytes: u32,
    pub frame_padding: u32,
    pub ordering: [u16; 128],
}
