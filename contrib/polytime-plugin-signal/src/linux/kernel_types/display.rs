// SPDX-License-Identifier: GPL-2.0-or-later

use super::{Endian, KernelType, KernelTypes, TypeError};
use alloc::{format, vec::Vec};

pub struct Displayed {
    pub bytes: Vec<u8>,
    pub length: usize,
}

impl Displayed {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            length: 0,
        }
    }

    fn append(
        &mut self,
        bytes: &[u8],
        capacity: usize,
    ) -> Result<(), TypeError> {
        self.length = self
            .length
            .checked_add(bytes.len())
            .filter(|&length| length <= i32::MAX as usize)
            .ok_or(TypeError::Unsupported("BTF display length"))?;
        let count = bytes.len().min(capacity.saturating_sub(self.bytes.len()));
        self.bytes.extend_from_slice(&bytes[..count]);
        Ok(())
    }

    fn extend(
        &mut self,
        other: Self,
        capacity: usize,
    ) -> Result<(), TypeError> {
        let length = self
            .length
            .checked_add(other.length)
            .filter(|&length| length <= i32::MAX as usize)
            .ok_or(TypeError::Unsupported("BTF display length"))?;
        self.append(&other.bytes, capacity)?;
        self.length = length;
        Ok(())
    }
}

struct Display<'a, F> {
    types: &'a KernelTypes,
    data: &'a [u8],
    flags: u64,
    capacity: usize,
    remaining: usize,
    pointer: F,
}

impl KernelTypes {
    pub fn display_extent(
        &self,
        target: KernelType,
    ) -> Result<usize, TypeError> {
        Ok(self.sized(target)?.size as usize)
    }

    pub fn display<F>(
        &self,
        target: KernelType,
        data: &[u8],
        flags: u64,
        capacity: usize,
        pointer: F,
    ) -> Result<Displayed, TypeError>
    where
        F: FnMut(u64, bool) -> Option<Vec<u8>>,
    {
        if flags & !15 != 0 || data.len() < self.display_extent(target)? {
            return Err(TypeError::Rejected("BTF display input"));
        }
        Display {
            types: self,
            data,
            flags,
            capacity,
            remaining: 1_000_000,
            pointer,
        }
        .value(target, 0, 0, 0, 0, None, false, false)
    }
}

impl<F: FnMut(u64, bool) -> Option<Vec<u8>>> Display<'_, F> {
    fn bits(
        &self,
        target: KernelType,
        offset: usize,
        start: usize,
        width: usize,
    ) -> Result<u128, TypeError> {
        if width == 0 || width > 128 || start > 7 || start + width > 128 {
            return Err(TypeError::Unsupported("BTF display integer extent"));
        }
        let count = (start + width).div_ceil(8);
        let bytes = self
            .data
            .get(
                offset
                    ..offset
                        .checked_add(count)
                        .ok_or(TypeError::Rejected("BTF display address"))?,
            )
            .ok_or(TypeError::Unsupported("BTF display memory extent"))?;
        let (table, _) = self.types.record(target)?;
        let mut value = 0u128;
        if table.endian == Endian::Little {
            for (index, byte) in bytes.iter().enumerate() {
                value |= u128::from(*byte) << (index * 8);
            }
            value >>= start;
        } else {
            for byte in bytes {
                value = (value << 8) | u128::from(*byte);
            }
            value >>= count * 8 - start - width;
        }
        Ok(if width == 128 {
            value
        } else {
            value & ((1u128 << width) - 1)
        })
    }

    fn label(
        &self,
        mut target: KernelType,
        member: Option<&[u8]>,
        array_member: bool,
    ) -> Result<Vec<u8>, TypeError> {
        if array_member {
            return Ok(Vec::new());
        }
        let mut name = None;
        let mut pointers = 0;
        let mut arrays = 0;
        let mut typedef = false;
        let mut end = None;
        for _ in 0..10 {
            let (table, record) = self.types.record(target)?;
            match record.kind {
                8 => {
                    if name.is_none() {
                        let bytes = table.name(record.name)?;
                        name = Some(bytes[..bytes.len().min(79)].to_vec());
                    }
                    typedef = true;
                }
                3 => arrays += 1,
                2 => pointers += 1,
                9..=11 | 18 => {}
                _ => {
                    let bytes = table.name(record.name)?;
                    end = Some((
                        record.kind,
                        bytes[..bytes.len().min(79)].to_vec(),
                    ));
                    break;
                }
            }
            let id = if record.kind == 3 {
                table.word(record.at + 12)?
            } else {
                record.size
            };
            if id == 0 {
                end = Some((0, Vec::new()));
                break;
            }
            target = KernelType {
                object: target.object,
                id,
            };
        }
        let Some((kind, base)) = end else {
            return Ok(Vec::new());
        };
        let paren = if pointers != 0 {
            ""
        } else if arrays != 0 {
            "["
        } else if matches!(kind, 4 | 5) {
            "{"
        } else {
            ""
        };
        let mut label = Vec::new();
        if self.flags & 2 == 0 {
            if let Some(member) = member.filter(|name| !name.is_empty()) {
                label.push(b'.');
                label.extend_from_slice(member);
                label.extend_from_slice(b" = ");
            }
            label.push(b'(');
            let name = name.unwrap_or(base);
            let prefix = if typedef {
                ""
            } else {
                match kind {
                    4 => "struct",
                    5 => "union",
                    6 | 19 => "enum",
                    _ => "",
                }
            };
            label.extend_from_slice(prefix.as_bytes());
            if !prefix.is_empty() && !name.is_empty() {
                label.push(b' ');
            }
            label.extend_from_slice(&name);
            if pointers != 0 {
                label.push(b' ');
            }
            for _ in 0..pointers {
                label.push(b'*');
            }
            for _ in 0..arrays {
                label.extend_from_slice(b"[]");
            }
            label.push(b')');
        }
        label.extend_from_slice(paren.as_bytes());
        label.truncate(79);
        Ok(label)
    }

    fn line(
        &self,
        output: &mut Displayed,
        depth: usize,
        label: &[u8],
        text: &[u8],
        delimiter: bool,
    ) -> Result<(), TypeError> {
        if self.flags & 1 == 0 {
            output.append(&[b' '; 32][..depth.min(32)], self.capacity)?;
        }
        output.append(label, self.capacity)?;
        output.append(text, self.capacity)?;
        if delimiter && depth != 0 {
            output.append(b",", self.capacity)?;
        }
        if self.flags & 1 == 0 {
            output.append(b"\n", self.capacity)?;
        }
        Ok(())
    }

    fn value(
        &mut self,
        declared: KernelType,
        offset: usize,
        bit: usize,
        width: usize,
        depth: usize,
        member: Option<&[u8]>,
        array_member: bool,
        character: bool,
    ) -> Result<Displayed, TypeError> {
        if depth >= 64 || self.remaining == 0 {
            return Err(TypeError::Unsupported("BTF display walk extent"));
        }
        self.remaining -= 1;
        let (target, kind, _) = self.types.kind(declared)?;
        let (table, record) = self.types.record(target)?;
        let label = self.label(declared, member, array_member)?;
        let mut output = Displayed::new();
        if width == 0 && matches!(kind, 3..=5) {
            let mut contents = Displayed::new();
            if kind == 3 {
                let element = KernelType {
                    object: target.object,
                    id: table.word(record.at + 12)?,
                };
                let count = table.word(record.at + 20)? as usize;
                let (_, elem_kind, elem_size) = self.types.kind(element)?;
                let size = if matches!(elem_kind, 1 | 4 | 5 | 6 | 16 | 19) {
                    elem_size as usize
                } else {
                    0
                };
                let character = elem_kind == 1 && size == 1;
                for index in 0..count {
                    let at = index
                        .checked_mul(size)
                        .and_then(|n| offset.checked_add(n))
                        .ok_or(TypeError::Rejected(
                            "BTF display array extent",
                        ))?;
                    if character && self.data.get(at) == Some(&0) {
                        break;
                    }
                    let child = self.value(
                        element,
                        at,
                        bit,
                        0,
                        depth + 1,
                        None,
                        true,
                        character,
                    )?;
                    contents.extend(child, self.capacity)?;
                }
            } else {
                for index in 0..record.count {
                    let at = record.at + 12 + index * 12;
                    let name = table.name(table.word(at)?)?;
                    let name = name[..name.len().min(79)].to_vec();
                    let child = KernelType {
                        object: target.object,
                        id: table.word(at + 4)?,
                    };
                    let (position, width) =
                        KernelTypes::member_offset(record, table.word(at + 8)?);
                    let at = offset.checked_add(position as usize / 8).ok_or(
                        TypeError::Rejected("BTF display member extent"),
                    )?;
                    let child = self.value(
                        child,
                        at,
                        position as usize & 7,
                        width as usize,
                        depth + 1,
                        Some(&name),
                        false,
                        false,
                    )?;
                    contents.extend(child, self.capacity)?;
                }
            }
            if depth != 0 && self.flags & 8 == 0 && contents.length == 0 {
                return Ok(output);
            }
            self.line(&mut output, depth, &label, b"", false)?;
            output.extend(contents, self.capacity)?;
            self.line(
                &mut output,
                depth,
                b"",
                if kind == 3 { b"]" } else { b"}" },
                true,
            )?;
            return Ok(output);
        }
        let (text, nonzero) = if width != 0 {
            let value = self.bits(target, offset, bit, width)?;
            (format!("0x{value:x}").into_bytes(), value != 0)
        } else {
            match kind {
                1 => {
                    let encoding = table.word(record.at + 12)?;
                    let start = bit + ((encoding >> 16) & 255) as usize;
                    let width = (encoding & 255) as usize;
                    let value = self.bits(
                        target,
                        offset.checked_add(start / 8).ok_or(
                            TypeError::Rejected("BTF display integer address"),
                        )?,
                        start & 7,
                        width,
                    )?;
                    let text = if start != 0
                        || !matches!(width, 8 | 16 | 32 | 64)
                    {
                        format!("0x{value:x}").into_bytes()
                    } else if character
                        && ((32..=126).contains(&value)
                            || (160..=255).contains(&value))
                    {
                        [b'\'', value as u8, b'\''].to_vec()
                    } else if encoding & (1 << 24) != 0 {
                        format!(
                            "{}",
                            ((value << (128 - width)) as i128) >> (128 - width)
                        )
                        .into_bytes()
                    } else {
                        format!("{value}").into_bytes()
                    };
                    (text, value != 0)
                }
                2 => {
                    let value = self.bits(target, offset, 0, 64)? as u64;
                    let mut text = b"0x".to_vec();
                    text.extend(
                        (self.pointer)(value, self.flags & 4 != 0).ok_or(
                            TypeError::Unsupported(
                                "BTF display pointer policy",
                            ),
                        )?,
                    );
                    (text, value != 0)
                }
                6 | 19 => {
                    let width = if kind == 6 { 32 } else { 64 };
                    let value = self.bits(target, offset, 0, width)?;
                    let mut name = None;
                    for index in 0..record.count {
                        let at = record.at
                            + 12
                            + index * if kind == 6 { 8 } else { 12 };
                        let mut candidate = u128::from(table.word(at + 4)?);
                        if kind == 19 {
                            candidate |= u128::from(table.word(at + 8)?) << 32;
                        }
                        if candidate == value {
                            name = Some(table.name(table.word(at)?)?.to_vec());
                            break;
                        }
                    }
                    if let Some(name) = name {
                        (name, true)
                    } else {
                        let text = if record.flag {
                            format!(
                                "{}",
                                ((value << (128 - width)) as i128)
                                    >> (128 - width)
                            )
                        } else {
                            format!("{value}")
                        };
                        (text.into_bytes(), value != 0)
                    }
                }
                _ => return Err(TypeError::Unsupported("BTF display kind")),
            }
        };
        if nonzero || self.flags & 8 != 0 || depth == 0 {
            self.line(&mut output, depth, &label, &text, true)?;
        }
        Ok(output)
    }
}
