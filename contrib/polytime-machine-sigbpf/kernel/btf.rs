// SPDX-License-Identifier: GPL-2.0-or-later
//! Build the module's BPF-facing types from the shared Rust operation layout.
//! Usage: btf BASE_BTF OUTPUT_BTF

mod abi;
#[path = "../src/types.rs"]
#[allow(dead_code)]
mod types;

use std::{
    io::{self, ErrorKind},
    mem::{offset_of, size_of},
};

fn invalid(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

fn word(bytes: &[u8], offset: usize, little: bool) -> io::Result<u32> {
    let end = offset.checked_add(4).ok_or_else(|| invalid("BTF word"))?;
    let value: [u8; 4] = bytes
        .get(offset..end)
        .ok_or_else(|| invalid("BTF word extent"))?
        .try_into()
        .map_err(|_| invalid("BTF word extent"))?;
    Ok(if little {
        u32::from_le_bytes(value)
    } else {
        u32::from_be_bytes(value)
    })
}

fn name(bytes: &[u8], offset: usize) -> io::Result<&[u8]> {
    let bytes = bytes
        .get(offset..)
        .ok_or_else(|| invalid("BTF name offset"))?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| invalid("BTF name terminator"))?;
    Ok(&bytes[..end])
}

struct Btf<'a> {
    base_strings: &'a [u8],
    next: u32,
    types: Vec<u8>,
    strings: Vec<u8>,
}

impl<'a> Btf<'a> {
    fn split(base: &'a [u8]) -> io::Result<(Self, u32, u32)> {
        let little = match base.get(..4) {
            Some([0x9f, 0xeb, 1, 0]) => true,
            Some([0xeb, 0x9f, 1, 0]) => false,
            _ => return Err(invalid("BTF header")),
        };
        let header = word(base, 4, little)? as usize;
        if header < 24 {
            return Err(invalid("BTF header extent"));
        }
        let section = |offset: usize, length: usize| {
            let start = header
                .checked_add(word(base, offset, little)? as usize)
                .ok_or_else(|| invalid("BTF section offset"))?;
            let end = start
                .checked_add(word(base, length, little)? as usize)
                .ok_or_else(|| invalid("BTF section extent"))?;
            base.get(start..end)
                .ok_or_else(|| invalid("BTF section extent"))
        };
        let types = section(8, 12)?;
        let strings = section(16, 20)?;
        if strings.first() != Some(&0) || strings.last() != Some(&0) {
            return Err(invalid("BTF string section"));
        }
        let mut common = None;
        let mut offset = 0usize;
        let mut next = 1u32;
        while offset < types.len() {
            let row = types
                .get(offset..)
                .ok_or_else(|| invalid("BTF type offset"))?;
            let info = word(row, 4, little)?;
            let size = word(row, 8, little)?;
            let kind = (info >> 24) & 0x1f;
            let count = (info & 0xffff) as usize;
            let extra = match kind {
                1 | 14 | 17 => 4,
                2 | 7..=12 | 16 | 18 => 0,
                3 => 12,
                4 | 5 | 15 | 19 => count * 12,
                6 | 13 => count * 8,
                _ => return Err(invalid("BTF type kind")),
            };
            let end = offset
                .checked_add(12 + extra)
                .filter(|end| *end <= types.len())
                .ok_or_else(|| invalid("BTF type extent"))?;
            if kind == 4
                && common.is_none()
                && name(strings, word(row, 0, little)? as usize)?
                    == b"bpf_struct_ops_common_value"
            {
                common = Some((next, size));
            }
            offset = end;
            next = next
                .checked_add(1)
                .filter(|next| *next <= 0x000f_ffff)
                .ok_or_else(|| invalid("BTF type count"))?;
        }
        let (common, size) =
            common.ok_or_else(|| invalid("missing common value"))?;
        Ok((
            Self {
                base_strings: strings,
                next,
                types: Vec::new(),
                strings: Vec::new(),
            },
            common,
            size,
        ))
    }

    fn string(&mut self, value: &str) -> io::Result<u32> {
        for (origin, strings) in [
            (0usize, self.base_strings),
            (self.base_strings.len(), self.strings.as_slice()),
        ] {
            let mut offset = 0usize;
            for row in strings.split_inclusive(|byte| *byte == 0) {
                if row.strip_suffix(&[0]) == Some(value.as_bytes()) {
                    return u32::try_from(origin + offset)
                        .map_err(|_| invalid("BTF string offset"));
                }
                offset += row.len();
            }
        }
        let offset = self
            .base_strings
            .len()
            .checked_add(self.strings.len())
            .and_then(|offset| u32::try_from(offset).ok())
            .filter(|offset| *offset <= 0x00ff_ffff)
            .ok_or_else(|| invalid("BTF string offset"))?;
        self.strings.extend_from_slice(value.as_bytes());
        self.strings.push(0);
        Ok(offset)
    }

    fn words(&mut self, words: &[u32]) {
        for value in words {
            self.types.extend_from_slice(&value.to_ne_bytes());
        }
    }

    fn add(
        &mut self,
        kind: u32,
        count: u32,
        size: u32,
        name: &str,
    ) -> io::Result<u32> {
        let id = self.next;
        self.next = id
            .checked_add(1)
            .filter(|next| *next <= 0x000f_ffff)
            .ok_or_else(|| invalid("BTF type count"))?;
        let name = self.string(name)?;
        self.words(&[name, kind << 24 | count, size]);
        Ok(id)
    }

    fn integer(&mut self, name: &str, bytes: u32) -> io::Result<u32> {
        let id = self.add(1, 0, bytes, name)?;
        self.words(&[bytes * 8]);
        Ok(id)
    }

    fn structure(
        &mut self,
        name: &str,
        bytes: usize,
        fields: &[(&str, u32, usize)],
    ) -> io::Result<u32> {
        let bytes =
            u32::try_from(bytes).map_err(|_| invalid("BTF structure size"))?;
        let count = u16::try_from(fields.len())
            .map_err(|_| invalid("BTF member count"))?;
        let id = self.add(4, u32::from(count), bytes, name)?;
        for &(name, field, offset) in fields {
            let offset = offset
                .checked_mul(8)
                .and_then(|offset| u32::try_from(offset).ok())
                .ok_or_else(|| invalid("BTF field offset"))?;
            let name = self.string(name)?;
            self.words(&[name, field, offset]);
        }
        Ok(id)
    }

    fn array(
        &mut self,
        index: u32,
        element: u32,
        count: u32,
    ) -> io::Result<u32> {
        let id = self.add(3, 0, 0, "")?;
        self.words(&[element, index, count]);
        Ok(id)
    }

    fn prototype(&mut self, scalar: u32) -> io::Result<u32> {
        let arguments = ["state", "input", "auxiliary", "metadata", "lane"];
        let id = self.add(13, arguments.len() as u32, scalar, "")?;
        for argument in arguments {
            let name = self.string(argument)?;
            self.words(&[name, scalar]);
        }
        Ok(id)
    }

    fn finish(self) -> io::Result<Vec<u8>> {
        let types = u32::try_from(self.types.len())
            .map_err(|_| invalid("BTF type section"))?;
        let strings = u32::try_from(self.strings.len())
            .map_err(|_| invalid("BTF string section"))?;
        let mut bytes =
            Vec::with_capacity(24 + self.types.len() + self.strings.len());
        bytes.extend_from_slice(&0xeb9fu16.to_ne_bytes());
        bytes.extend_from_slice(&[1, 0]);
        for value in [24, 0, types, types, strings] {
            bytes.extend_from_slice(&value.to_ne_bytes());
        }
        bytes.extend_from_slice(&self.types);
        bytes.extend_from_slice(&self.strings);
        Ok(bytes)
    }
}

fn main() -> io::Result<()> {
    let arguments: Vec<_> = std::env::args_os().collect();
    if arguments.len() != 3 {
        return Err(io::Error::other("expected BASE_BTF OUTPUT_BTF"));
    }
    let base = std::fs::read(&arguments[1])?;
    let (mut btf, common, common_size) = Btf::split(&base)?;
    let data_offset = common_size
        .checked_next_multiple_of(64)
        .ok_or_else(|| invalid("BPF common layout extent"))?;
    if data_offset != 64 {
        return Err(invalid("unexpected BPF common layout"));
    }
    let scalar = btf.integer("sigbpf_scalar", 8)?;
    let word = btf.integer("sigbpf_channel", 4)?;
    let condition = btf.structure(
        "sigbpf_condition",
        size_of::<types::Condition>(),
        &[
            ("mask", scalar, offset_of!(types::Condition, mask)),
            ("value", scalar, offset_of!(types::Condition, value)),
            ("argument", word, offset_of!(types::Condition, argument)),
            ("reserved", word, offset_of!(types::Condition, reserved)),
        ],
    )?;
    let projection = btf.structure(
        "sigbpf_projection",
        size_of::<types::Projection>(),
        &[
            ("mask", scalar, offset_of!(types::Projection, mask)),
            ("value", word, offset_of!(types::Projection, value)),
            ("shift", word, offset_of!(types::Projection, shift)),
        ],
    )?;
    let conditions = btf.array(word, condition, 4)?;
    let projections = btf.array(word, projection, 4)?;
    let rule = btf.structure(
        "sigbpf_rule",
        size_of::<types::Rule>(),
        &[
            (
                "conditions",
                conditions,
                offset_of!(types::Rule, conditions),
            ),
            (
                "projections",
                projections,
                offset_of!(types::Rule, projections),
            ),
            ("expected", scalar, offset_of!(types::Rule, expected)),
            (
                "condition_count",
                word,
                offset_of!(types::Rule, condition_count),
            ),
            (
                "projection_count",
                word,
                offset_of!(types::Rule, projection_count),
            ),
        ],
    )?;
    let rules = btf.array(word, rule, types::MAX_RULES as u32)?;
    let prototype = btf.prototype(scalar)?;
    let pointer = btf.add(2, 0, prototype, "")?;
    let short = btf.integer("sigbpf_short", 2)?;
    let ordering = btf.array(word, short, 128)?;
    let frame_words = btf.array(word, scalar, 256)?;
    let frame = btf.structure("sigbpf_frame", size_of::<abi::Frame>(), &[("words", frame_words, 0)])?;
    let frame_pointer = btf.add(2, 0, frame, "")?;
    let frame_prototype = btf.add(13, 1, scalar, "")?;
    let frame_argument = btf.string("frame")?;
    btf.words(&[frame_argument, frame_pointer]);
    let frame_callback = btf.add(2, 0, frame_prototype, "")?;
    let operations = btf.structure(
        "sigbpf_ops",
        size_of::<abi::Operations>(),
        &[
            ("hold", pointer, offset_of!(abi::Operations, hold)),
            ("paired", pointer, offset_of!(abi::Operations, paired)),
            ("channel", word, offset_of!(abi::Operations, channel)),
            ("reserved", word, offset_of!(abi::Operations, reserved)),
            (
                "transition",
                pointer,
                offset_of!(abi::Operations, transition),
            ),
            ("rule_count", word, offset_of!(abi::Operations, rule_count)),
            (
                "rule_reserved",
                word,
                offset_of!(abi::Operations, rule_reserved),
            ),
            ("rules", rules, offset_of!(abi::Operations, rules)),
            ("frame", frame_callback, offset_of!(abi::Operations, frame)),
            ("meaning", scalar, offset_of!(abi::Operations, meaning)),
            ("frame_words", word, offset_of!(abi::Operations, frame_words)),
            ("frame_reserved", word, offset_of!(abi::Operations, frame_reserved)),
            ("meaning_bytes", word, offset_of!(abi::Operations, meaning_bytes)),
            ("frame_padding", word, offset_of!(abi::Operations, frame_padding)),
            ("ordering", ordering, offset_of!(abi::Operations, ordering)),
        ],
    )?;
    let bytes = (data_offset as usize + size_of::<abi::Operations>())
        .next_multiple_of(64);
    btf.structure(
        "bpf_struct_ops_sigbpf_ops",
        bytes,
        &[
            ("common", common, 0),
            ("data", operations, data_offset as usize),
        ],
    )?;
    for name in [
        "sigbpf_hold_stub",
        "sigbpf_pair_stub",
        "sigbpf_transition_stub",
    ] {
        btf.add(12, 1, prototype, name)?;
    }
    for name in ["sigbpf_frame_stub"] {
        btf.add(12, 1, frame_prototype, name)?;
    }
    std::fs::write(&arguments[2], btf.finish()?)
}
