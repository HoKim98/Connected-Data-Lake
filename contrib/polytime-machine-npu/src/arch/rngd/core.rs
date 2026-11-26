//! The A64 instruction set of the cores of the processing elements: the
//! assembler of the entry of each stage text, of the resident loop and of the
//! management programs. Each branch names its label, and `finish` resolves
//! every branch and every address against the labels.

use ::alloc::{
    borrow::ToOwned, collections::BTreeMap, string::String, vec::Vec,
};

use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

/// The form of one branch: an unconditional branch, a branch with link, a
/// conditional branch of its condition code, a compare-and-branch of its
/// register on zero or on nonzero, and the address of a label.
#[derive(Copy, Clone)]
#[cfg_attr(
    not(feature = "linux"),
    expect(dead_code, reason = "the resident loop of the card session links")
)]
enum Branch {
    Direct,
    Link,
    Condition(u8),
    Zero(u8, bool),
    Address(u8),
}

/// One program under assembly: its bytes, the offset of each label and the
/// branches that name a label.
#[derive(Default)]
pub(crate) struct Image {
    pub(crate) bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    branches: Vec<(usize, String, Branch)>,
}

#[cfg_attr(
    not(feature = "linux"),
    expect(
        dead_code,
        reason = "the resident loop of the card session writes \
              every form"
    )
)]
impl Image {
    pub(crate) fn word(&mut self, word: u32) {
        self.bytes.extend_from_slice(&word.to_le_bytes());
    }

    pub(crate) fn label(&mut self, name: &str) {
        self.labels.insert(name.to_owned(), self.bytes.len());
    }

    pub(crate) fn pad(&mut self, extent: usize) -> Result<()> {
        if self.bytes.len() > extent {
            let bytes = self.bytes.len();
            bail!(InvalidInput, "a section of {bytes} bytes passes {extent}")
        }
        self.bytes.resize(extent, 0);
        Ok(())
    }

    fn branch(&mut self, name: &str, kind: Branch) {
        self.branches
            .push((self.bytes.len(), name.to_owned(), kind));
        self.word(0);
    }

    pub(crate) fn b(&mut self, name: &str) {
        self.branch(name, Branch::Direct);
    }

    pub(crate) fn bl(&mut self, name: &str) {
        self.branch(name, Branch::Link);
    }

    pub(crate) fn cond(&mut self, condition: u8, name: &str) {
        self.branch(name, Branch::Condition(condition));
    }

    pub(crate) fn cbz(&mut self, reg: u8, name: &str) {
        self.branch(name, Branch::Zero(reg, false));
    }

    pub(crate) fn cbnz(&mut self, reg: u8, name: &str) {
        self.branch(name, Branch::Zero(reg, true));
    }

    pub(crate) fn addr(&mut self, reg: u8, name: &str) {
        self.branch(name, Branch::Address(reg));
    }

    pub(crate) fn mov(&mut self, reg: u8, value: u64) {
        self.word(
            0xd280_0000 | (((value & 65535) as u32) << 5) | u32::from(reg),
        );
        for shift in 1..4 {
            let part = ((value >> (16 * shift)) & 65535) as u32;
            if part != 0 {
                self.word(
                    0xf280_0000 | (shift << 21) | (part << 5) | u32::from(reg),
                );
            }
        }
    }

    pub(crate) fn copy(&mut self, dst: u8, src: u8) {
        self.word(0xaa00_03e0 | (u32::from(src) << 16) | u32::from(dst));
    }

    pub(crate) fn addi(&mut self, dst: u8, src: u8, value: u32) {
        self.word(
            0x9100_0000
                | (value << 10)
                | (u32::from(src) << 5)
                | u32::from(dst),
        );
    }

    pub(crate) fn subi(&mut self, dst: u8, src: u8, value: u32) {
        self.word(
            0xd100_0000
                | (value << 10)
                | (u32::from(src) << 5)
                | u32::from(dst),
        );
    }

    pub(crate) fn add(&mut self, dst: u8, left: u8, right: u8) {
        self.word(
            0x8b00_0000
                | (u32::from(right) << 16)
                | (u32::from(left) << 5)
                | u32::from(dst),
        );
    }

    pub(crate) fn sub(&mut self, dst: u8, left: u8, right: u8) {
        self.word(
            0xcb00_0000
                | (u32::from(right) << 16)
                | (u32::from(left) << 5)
                | u32::from(dst),
        );
    }

    pub(crate) fn and(&mut self, dst: u8, left: u8, right: u8) {
        self.word(
            0x8a00_0000
                | (u32::from(right) << 16)
                | (u32::from(left) << 5)
                | u32::from(dst),
        );
    }

    pub(crate) fn or(&mut self, dst: u8, left: u8, right: u8) {
        self.word(
            0xaa00_0000
                | (u32::from(right) << 16)
                | (u32::from(left) << 5)
                | u32::from(dst),
        );
    }

    pub(crate) fn cmp(&mut self, left: u8, right: u8) {
        self.word(
            0xeb00_001f | (u32::from(right) << 16) | (u32::from(left) << 5),
        );
    }

    pub(crate) fn cmpi(&mut self, left: u8, value: u64) {
        self.word(
            0xf100_001f | ((value as u32) << 10) | (u32::from(left) << 5),
        );
    }

    pub(crate) fn lsl(&mut self, dst: u8, src: u8, shift: u32) {
        self.word(
            0xd340_0000
                | (((64 - shift) % 64) << 16)
                | ((63 - shift) << 10)
                | (u32::from(src) << 5)
                | u32::from(dst),
        );
    }

    pub(crate) fn lsr(&mut self, dst: u8, src: u8, shift: u32) {
        self.word(
            0xd340_fc00
                | (shift << 16)
                | (u32::from(src) << 5)
                | u32::from(dst),
        );
    }

    pub(crate) fn ldr(&mut self, reg: u8, base: u8, offset: u32, width: u32) {
        let op = match width {
            1 => 0x3940_0000,
            2 => 0x7940_0000,
            4 => 0xb940_0000,
            _ => 0xf940_0000,
        };
        self.word(
            op | ((offset / width) << 10)
                | (u32::from(base) << 5)
                | u32::from(reg),
        );
    }

    pub(crate) fn str(&mut self, reg: u8, base: u8, offset: u32, width: u32) {
        let op = match width {
            1 => 0x3900_0000,
            2 => 0x7900_0000,
            4 => 0xb900_0000,
            _ => 0xf900_0000,
        };
        self.word(
            op | ((offset / width) << 10)
                | (u32::from(base) << 5)
                | u32::from(reg),
        );
    }

    pub(crate) fn pair(
        &mut self,
        load: bool,
        left: u8,
        right: u8,
        base: u8,
        offset: u32,
    ) {
        self.word(
            (if load { 0xa940_0000 } else { 0xa900_0000 })
                | ((offset / 8) << 15)
                | (u32::from(right) << 10)
                | (u32::from(base) << 5)
                | u32::from(left),
        );
    }

    pub(crate) fn br(&mut self, reg: u8) {
        self.word(0xd61f_0000 | (u32::from(reg) << 5));
    }

    pub(crate) fn blr(&mut self, reg: u8) {
        self.word(0xd63f_0000 | (u32::from(reg) << 5));
    }

    pub(crate) fn ret(&mut self) {
        self.word(0xd65f_03c0);
    }

    pub(crate) fn dsb(&mut self) {
        self.word(0xd503_3f9f);
    }

    pub(crate) fn isb(&mut self) {
        self.word(0xd503_3fdf);
    }

    pub(crate) fn finish(mut self) -> Result<Vec<u8>> {
        for (offset, label, kind) in self.branches {
            let target = *self.labels.get(&label).ok_or_else(|| {
                error!(InvalidInput, "the label {label} stands nowhere")
            })?;
            let delta = target as i64 - offset as i64;
            let word = match kind {
                Branch::Direct => {
                    0x1400_0000 | (((delta >> 2) as u32) & 0x03ff_ffff)
                }
                Branch::Link => {
                    0x9400_0000 | (((delta >> 2) as u32) & 0x03ff_ffff)
                }
                Branch::Condition(code) => {
                    0x5400_0000
                        | ((((delta >> 2) as u32) & 0x7ffff) << 5)
                        | u32::from(code)
                }
                Branch::Zero(reg, nonzero) => {
                    (if nonzero { 0xb500_0000 } else { 0xb400_0000 })
                        | ((((delta >> 2) as u32) & 0x7ffff) << 5)
                        | u32::from(reg)
                }
                Branch::Address(reg) => {
                    0x1000_0000
                        | (((delta as u32) & 3) << 29)
                        | ((((delta >> 2) as u32) & 0x7ffff) << 5)
                        | u32::from(reg)
                }
            };
            self.bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        }
        Ok(self.bytes)
    }
}
