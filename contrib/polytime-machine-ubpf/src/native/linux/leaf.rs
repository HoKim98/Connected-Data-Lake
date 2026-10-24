// SPDX-License-Identifier: MIT

use std::{collections::BTreeSet, string::String, vec::Vec};

pub const LEAF_CALL_BASE: u32 = 0x9000_0000;
pub const LEAF_CALL_END: u32 = 0x900f_ffff;

#[derive(Clone)]
enum Operand {
    Register(usize),
    Immediate(u64),
    Address {
        base: Option<usize>,
        index: Option<usize>,
        scale: u8,
        displacement: i64,
    },
}

#[derive(Clone, Copy)]
enum Operator {
    Move,
    Select(u8),
    Zero,
    Add,
    Subtract,
    Compare,
    And,
    CheckAnd,
    Or,
    Xor,
    Sign32,
}

#[derive(Clone)]
struct Operation {
    destination: usize,
    source: Operand,
    operator: Operator,
    wide: bool,
}

#[derive(Default)]
struct Flags {
    carry: bool,
    zero: bool,
    sign: bool,
    overflow: bool,
    parity: bool,
}

impl Flags {
    fn condition(&self, condition: u8) -> bool {
        match condition {
            0 => self.overflow,
            1 => !self.overflow,
            2 => self.carry,
            3 => !self.carry,
            4 => self.zero,
            5 => !self.zero,
            6 => self.carry || self.zero,
            7 => !self.carry && !self.zero,
            8 => self.sign,
            9 => !self.sign,
            10 => self.parity,
            11 => !self.parity,
            12 => self.sign != self.overflow,
            13 => self.sign == self.overflow,
            14 => self.zero || self.sign != self.overflow,
            15 => !self.zero && self.sign == self.overflow,
            _ => unreachable!(),
        }
    }

    fn arithmetic(
        &mut self,
        operator: Operator,
        left: u64,
        right: u64,
        result: u64,
        wide: bool,
    ) {
        let mask = if wide { u64::MAX } else { u64::from(u32::MAX) };
        let sign = if wide { 1u64 << 63 } else { 1u64 << 31 };
        let left = left & mask;
        let right = right & mask;
        let result = result & mask;
        self.zero = result == 0;
        self.sign = result & sign != 0;
        self.parity = (result as u8).count_ones() % 2 == 0;
        (self.carry, self.overflow) = match operator {
            Operator::Add => (
                result < left,
                (!(left ^ right) & (left ^ result) & sign) != 0,
            ),
            Operator::Subtract | Operator::Compare => {
                (left < right, ((left ^ right) & (left ^ result) & sign) != 0)
            }
            _ => (false, false),
        };
    }
}

/// A bounded, register-only System V function decoded from its live text.
#[derive(Clone)]
pub struct LeafFunction {
    operations: Vec<Operation>,
    arguments: usize,
    returns: bool,
}

impl LeafFunction {
    pub fn decode(
        entry: u64,
        regions: &[(u64, &[u8])],
        arguments: usize,
        returns: bool,
    ) -> Result<Self, String> {
        if arguments > 5 || regions.is_empty() || regions.len() > 8 {
            return Err("leaf function ABI extent".into());
        }
        for (index, &(start, bytes)) in regions.iter().enumerate() {
            let end = start
                .checked_add(bytes.len() as u64)
                .filter(|_| !bytes.is_empty() && bytes.len() <= 4096)
                .ok_or("leaf text extent")?;
            if regions[..index].iter().any(|&(other, text)| {
                other < end && start < other.saturating_add(text.len() as u64)
            }) {
                return Err("leaf text overlap".into());
            }
        }
        let mut defined = [false; 16];
        for &register in [7, 6, 2, 1, 8].iter().take(arguments) {
            defined[register] = true;
        }
        let mut operations = Vec::new();
        let mut flags_defined = false;
        let mut address = entry;
        let mut visited = BTreeSet::new();
        for _ in 0..128 {
            if !visited.insert(address) {
                return Err("leaf cyclic control flow".into());
            }
            let bytes = regions
                .iter()
                .find_map(|&(start, bytes)| {
                    let offset =
                        usize::try_from(address.checked_sub(start)?).ok()?;
                    bytes.get(offset..).filter(|bytes| !bytes.is_empty())
                })
                .ok_or("leaf instruction address")?;
            let nops: &[&[u8]] = &[
                &[0xf3, 0x0f, 0x1e, 0xfa],
                &[0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0],
                &[0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0],
                &[0x0f, 0x1f, 0x80, 0, 0, 0, 0],
                &[0x66, 0x0f, 0x1f, 0x44, 0, 0],
                &[0x0f, 0x1f, 0x44, 0, 0],
                &[0x0f, 0x1f, 0x40, 0],
                &[0x0f, 0x1f, 0],
                &[0x66, 0x90],
                &[0x90],
            ];
            if let Some(nop) = nops.iter().find(|nop| bytes.starts_with(nop)) {
                address = address
                    .checked_add(nop.len() as u64)
                    .ok_or("leaf next address")?;
                continue;
            }
            if bytes[0] == 0xc3 {
                if returns && !defined[0] {
                    return Err("leaf return register definition".into());
                }
                return Ok(Self {
                    operations,
                    arguments,
                    returns,
                });
            }
            let prefix = usize::from(bytes[0] == 0x2e);
            if bytes.get(prefix) == Some(&0xe9)
                || bytes.get(prefix) == Some(&0xeb)
            {
                let short = bytes[prefix] == 0xeb;
                let length = prefix + if short { 2 } else { 5 };
                let displacement = if short {
                    i64::from(
                        *bytes.get(prefix + 1).ok_or("leaf branch extent")?
                            as i8,
                    )
                } else {
                    i64::from(i32::from_le_bytes(
                        bytes
                            .get(prefix + 1..length)
                            .ok_or("leaf branch extent")?
                            .try_into()
                            .unwrap(),
                    ))
                };
                address = address
                    .checked_add(length as u64)
                    .and_then(|next| next.checked_add_signed(displacement))
                    .ok_or("leaf branch address")?;
                continue;
            }
            let mut position = 0;
            let rex = if (0x40..=0x4f).contains(&bytes[0]) {
                position += 1;
                bytes[0]
            } else {
                0
            };
            let wide = rex & 8 != 0;
            let opcode = *bytes.get(position).ok_or("leaf opcode extent")?;
            position += 1;
            if rex & 2 != 0 && opcode != 0x8d {
                return Err("leaf addressing extension".into());
            }
            let mut operation = if (0xb8..=0xbf).contains(&opcode) {
                let length = if wide { 8 } else { 4 };
                let immediate = bytes
                    .get(position..position + length)
                    .ok_or("leaf immediate extent")?;
                position += length;
                Operation {
                    destination: usize::from(opcode - 0xb8 + (rex & 1) * 8),
                    source: Operand::Immediate(if wide {
                        u64::from_le_bytes(immediate.try_into().unwrap())
                    } else {
                        u64::from(u32::from_le_bytes(
                            immediate.try_into().unwrap(),
                        ))
                    }),
                    operator: Operator::Move,
                    wide,
                }
            } else if opcode == 0x8d {
                let modrm =
                    *bytes.get(position).ok_or("leaf address operand")?;
                position += 1;
                let mode = modrm >> 6;
                if mode == 3 {
                    return Err("leaf address register encoding".into());
                }
                let destination =
                    usize::from(((modrm >> 3) & 7) + (rex & 4) * 2);
                let rm = modrm & 7;
                let (base, index, scale) = if rm == 4 {
                    let sib =
                        *bytes.get(position).ok_or("leaf address index")?;
                    position += 1;
                    let base = if mode == 0 && sib & 7 == 5 {
                        None
                    } else {
                        Some(usize::from((sib & 7) + (rex & 1) * 8))
                    };
                    let index = usize::from(((sib >> 3) & 7) + (rex & 2) * 4);
                    (base, (index != 4).then_some(index), 1u8 << (sib >> 6))
                } else {
                    if mode == 0 && rm == 5 {
                        return Err("leaf instruction relative address".into());
                    }
                    (Some(usize::from(rm + (rex & 1) * 8)), None, 1)
                };
                let displacement = if mode == 1 {
                    let value = i64::from(
                        *bytes
                            .get(position)
                            .ok_or("leaf address displacement")?
                            as i8,
                    );
                    position += 1;
                    value
                } else if mode == 2 || base.is_none() {
                    let value = i64::from(i32::from_le_bytes(
                        bytes
                            .get(position..position + 4)
                            .ok_or("leaf address displacement")?
                            .try_into()
                            .unwrap(),
                    ));
                    position += 4;
                    value
                } else {
                    0
                };
                Operation {
                    destination,
                    source: Operand::Address {
                        base,
                        index,
                        scale,
                        displacement,
                    },
                    operator: Operator::Move,
                    wide,
                }
            } else if matches!(opcode, 0x81 | 0x83 | 0xc7) {
                let modrm =
                    *bytes.get(position).ok_or("leaf immediate operand")?;
                position += 1;
                if modrm >> 6 != 3 || rex & 4 != 0 {
                    return Err("leaf immediate register encoding".into());
                }
                let operator = match (opcode, (modrm >> 3) & 7) {
                    (0xc7, 0) => Operator::Move,
                    (0xc7, _) => {
                        return Err("leaf immediate move encoding".into());
                    }
                    (_, 0) => Operator::Add,
                    (_, 1) => Operator::Or,
                    (_, 4) => Operator::And,
                    (_, 5) => Operator::Subtract,
                    (_, 6) => Operator::Xor,
                    (_, 7) => Operator::Compare,
                    _ => return Err("leaf immediate operation".into()),
                };
                let immediate = if opcode == 0x83 {
                    let value = i64::from(
                        *bytes.get(position).ok_or("leaf immediate extent")?
                            as i8,
                    );
                    position += 1;
                    value
                } else {
                    let value = i64::from(i32::from_le_bytes(
                        bytes
                            .get(position..position + 4)
                            .ok_or("leaf immediate extent")?
                            .try_into()
                            .unwrap(),
                    ));
                    position += 4;
                    value
                };
                Operation {
                    destination: usize::from((modrm & 7) + (rex & 1) * 8),
                    source: Operand::Immediate(immediate.cast_unsigned()),
                    operator,
                    wide,
                }
            } else if opcode == 0x0f {
                let select =
                    *bytes.get(position).ok_or("leaf condition opcode")?;
                position += 1;
                if !wide || !(0x40..=0x4f).contains(&select) || !flags_defined {
                    return Err("leaf condition instruction".into());
                }
                let modrm =
                    *bytes.get(position).ok_or("leaf condition operand")?;
                position += 1;
                if modrm >> 6 != 3 {
                    return Err("leaf condition memory operand".into());
                }
                Operation {
                    destination: usize::from(
                        ((modrm >> 3) & 7) + (rex & 4) * 2,
                    ),
                    source: Operand::Register(usize::from(
                        (modrm & 7) + (rex & 1) * 8,
                    )),
                    operator: Operator::Select(select - 0x40),
                    wide,
                }
            } else {
                let operator = match opcode {
                    0x89 | 0x8b => Operator::Move,
                    0x63 if wide => Operator::Sign32,
                    0x01 | 0x03 => Operator::Add,
                    0x29 | 0x2b => Operator::Subtract,
                    0x39 | 0x3b => Operator::Compare,
                    0x21 | 0x23 => Operator::And,
                    0x85 => Operator::CheckAnd,
                    0x09 | 0x0b => Operator::Or,
                    0x31 | 0x33 => Operator::Xor,
                    _ => return Err("leaf register instruction".into()),
                };
                let modrm = *bytes
                    .get(position)
                    .ok_or("leaf register operand extent")?;
                position += 1;
                if modrm >> 6 != 3 {
                    return Err("leaf memory operand".into());
                }
                let register = usize::from(((modrm >> 3) & 7) + (rex & 4) * 2);
                let rm = usize::from((modrm & 7) + (rex & 1) * 8);
                let (destination, source) = if opcode & 2 != 0 {
                    (register, rm)
                } else {
                    (rm, register)
                };
                Operation {
                    destination,
                    source: Operand::Register(source),
                    operator,
                    wide,
                }
            };
            if !matches!(
                operation.operator,
                Operator::Compare | Operator::CheckAnd
            ) && !matches!(operation.destination, 0..=2 | 6..=11)
            {
                return Err("leaf preserved register write".into());
            }
            if matches!(operation.operator, Operator::Xor)
                && matches!(operation.source, Operand::Register(source) if source == operation.destination)
            {
                operation.source = Operand::Immediate(0);
                operation.operator = Operator::Zero;
            }
            if matches!(operation.source, Operand::Register(source) if !defined[source])
                || matches!(operation.source, Operand::Address { base, index, .. } if base.into_iter().chain(index).any(|register| !defined[register]))
                || !matches!(
                    operation.operator,
                    Operator::Move | Operator::Sign32 | Operator::Zero
                ) && !defined[operation.destination]
            {
                return Err("leaf register definition".into());
            }
            defined[operation.destination] = true;
            if !matches!(
                operation.operator,
                Operator::Move | Operator::Sign32 | Operator::Select(_)
            ) {
                flags_defined = true;
            }
            operations.push(operation);
            address = address
                .checked_add(position as u64)
                .ok_or("leaf next address")?;
        }
        Err("leaf instruction bound".into())
    }

    pub fn execute(&self, arguments: &[u64; 5]) -> u64 {
        let mut registers = [0u64; 16];
        let mut flags = Flags::default();
        for (&register, &value) in
            [7, 6, 2, 1, 8].iter().zip(arguments).take(self.arguments)
        {
            registers[register] = value;
        }
        for operation in &self.operations {
            let source = match operation.source {
                Operand::Immediate(value) => value,
                Operand::Register(register) => registers[register],
                Operand::Address {
                    base,
                    index,
                    scale,
                    displacement,
                } => base
                    .map_or(0, |register| registers[register])
                    .wrapping_add(
                        index
                            .map_or(0, |register| registers[register])
                            .wrapping_mul(u64::from(scale)),
                    )
                    .wrapping_add_signed(displacement),
            };
            let destination = registers[operation.destination];
            let result = match operation.operator {
                Operator::Move => source,
                Operator::Select(condition) => {
                    if flags.condition(condition) {
                        source
                    } else {
                        destination
                    }
                }
                Operator::Zero => 0,
                Operator::Add => destination.wrapping_add(source),
                Operator::Subtract | Operator::Compare => {
                    destination.wrapping_sub(source)
                }
                Operator::And | Operator::CheckAnd => destination & source,
                Operator::Or => destination | source,
                Operator::Xor => destination ^ source,
                Operator::Sign32 => (source as i32 as i64).cast_unsigned(),
            };
            if !matches!(
                operation.operator,
                Operator::Move | Operator::Sign32 | Operator::Select(_)
            ) {
                flags.arithmetic(
                    operation.operator,
                    destination,
                    source,
                    result,
                    operation.wide,
                );
            }
            if matches!(
                operation.operator,
                Operator::Compare | Operator::CheckAnd
            ) {
                continue;
            }
            registers[operation.destination] = if operation.wide {
                result
            } else {
                u64::from(result as u32)
            };
        }
        if self.returns { registers[0] } else { 0 }
    }
}
