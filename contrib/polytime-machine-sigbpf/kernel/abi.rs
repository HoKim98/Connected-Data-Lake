// SPDX-License-Identifier: GPL-2.0-or-later
//! Fixed BPF operation layout shared with the module BTF builder.

pub type Step = unsafe extern "C" fn(u64, u64, u64, u64, u64) -> u64;

#[repr(C)]
pub struct Operations {
    pub hold: Step,
    pub paired: Step,
    pub channel: u32,
    pub reserved: u32,
}
