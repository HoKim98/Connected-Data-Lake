// SPDX-License-Identifier: MIT

use super::*;

#[derive(Clone, Debug)]
pub struct NativeBloom {
    pub(super) handle: u64,
    pub(super) value_size: usize,
    pub(super) offset: usize,
    pub(super) mask: u32,
    pub(super) seed: u32,
    pub(super) functions: u32,
}

impl NativeBloom {
    pub fn new(
        handle: u64,
        value_size: usize,
        offset: usize,
        mask: u32,
        seed: u32,
        functions: u32,
    ) -> Result<Self, String> {
        let bits = u64::from(mask) + 1;
        if handle == 0
            || value_size == 0
            || value_size > u32::MAX as usize
            || bits < 64
            || !bits.is_power_of_two()
            || !(1..=15).contains(&functions)
        {
            return Err("bloom map dimensions".into());
        }
        let length = usize::try_from(bits / 8)
            .map_err(|_| "bloom map storage extent")?;
        offset
            .checked_add(length)
            .ok_or("bloom map offset overflow")?;
        Ok(Self {
            handle,
            value_size,
            offset,
            mask,
            seed,
            functions,
        })
    }

    pub fn handle(&self) -> u64 {
        self.handle
    }

    pub(super) fn extent(&self) -> (usize, usize) {
        (
            self.offset,
            self.offset + ((u64::from(self.mask) + 1) / 8) as usize,
        )
    }
}
