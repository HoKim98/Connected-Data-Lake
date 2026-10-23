// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    Decision, Instruction, MapInfo, Number, Profile, State, Value, reject,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Allocation {
    pub identity: usize,
    pub nullable: bool,
    pub size: u32,
    pub fixed: i64,
    pub offset: Number,
}

impl Allocation {
    pub fn arithmetic(
        mut self,
        pc: usize,
        number: Number,
        instruction: Instruction,
        profile: Profile,
    ) -> Result<Self, Decision> {
        if self.nullable {
            return Err(reject(pc, "nullable ring arithmetic"));
        }
        let subtract = instruction.code & 0xf0 == 0x10;
        if let Some(value) = number.exact() {
            self.fixed = if subtract {
                self.fixed.checked_sub(value as i64)
            } else {
                self.fixed.checked_add(value as i64)
            }
            .ok_or_else(|| reject(pc, "ring arithmetic overflow"))?;
        } else {
            self.offset = Number::arithmetic(self.offset, number, instruction);
        }
        if self.fixed <= -(1 << 29) || self.fixed >= 1 << 29 {
            return Err(reject(pc, "ring arithmetic range"));
        }
        for value in [self.offset, number] {
            let (lo, hi) = value.signed_bounds();
            if lo <= -(1 << 29) || hi >= 1 << 29 {
                return Err(reject(pc, "ring arithmetic range"));
            }
        }
        if !profile.privileged && instruction.code & 8 != 0 {
            return Err(reject(pc, "unprivileged ring arithmetic"));
        }
        Ok(self)
    }

    pub fn access(
        self,
        pc: usize,
        immediate: i64,
        width: usize,
        aligned: bool,
    ) -> Result<(), Decision> {
        if self.nullable {
            return Err(reject(pc, "nullable ring access"));
        }
        if self.offset.hi >= 1 << 29 {
            return Err(reject(pc, "unbounded ring offset"));
        }
        let fixed = self
            .fixed
            .checked_add(immediate)
            .ok_or_else(|| reject(pc, "ring address overflow"))?;
        let address = self.offset.displaced(fixed);
        let (lo, hi) = address.signed_bounds();
        if lo < 0
            || hi < 0
            || width as u64 > self.size as u64
            || hi as u64 > self.size as u64 - width as u64
        {
            return Err(reject(pc, "ring memory bounds"));
        }
        if aligned
            && width > 1
            && (address.value | address.mask) & (width as u64 - 1) != 0
        {
            return Err(reject(pc, "ring memory alignment"));
        }
        Ok(())
    }
}

pub(super) fn call(
    state: &mut State,
    ordinal: i32,
    profile: Profile,
    maps: &[MapInfo],
    stack_depths: &mut [usize],
    identity: usize,
) -> Result<(), Decision> {
    let pc = state.pc;
    let read = |r: usize| match state.regs[r] {
        Value::Unset => Err(reject(pc, "uninitialized helper argument")),
        value => Ok(value),
    };
    let anything = |value: Value| {
        if value.scalar().is_none() && !profile.privileged {
            Err(reject(pc, "pointer helper argument"))
        } else {
            Ok(())
        }
    };
    let returned = match ordinal {
        130 | 131 | 134 => {
            let Value::Map(index) = read(1)? else {
                return Err(reject(pc, "ring map argument"));
            };
            if maps[index].map_type != 27 {
                return Err(reject(pc, "ring helper map kind"));
            }
            match ordinal {
                131 => {
                    let size =
                        read(2)?.number().and_then(Number::exact).ok_or_else(
                            || reject(pc, "ring allocation size constant"),
                        )?;
                    anything(read(3)?)?;
                    state.references.insert(identity);
                    Value::Ring(Allocation {
                        identity,
                        nullable: true,
                        size: size as u32,
                        fixed: 0,
                        offset: Number::constant(0),
                    })
                }
                130 => {
                    let pointer = read(2)?;
                    let size = read(3)?
                        .number()
                        .ok_or_else(|| reject(pc, "ring output size scalar"))?;
                    anything(read(4)?)?;
                    if size.signed_bounds().0 < 0 || size.hi >= 1 << 29 {
                        return Err(reject(pc, "ring output size bounds"));
                    }
                    read_memory(
                        state,
                        pointer,
                        size.hi as usize,
                        profile,
                        maps,
                        stack_depths,
                    )?;
                    Value::numeric(Number::unknown(), identity << 4)
                }
                _ => {
                    anything(read(2)?)?;
                    Value::numeric(Number::unknown(), identity << 4)
                }
            }
        }
        132 | 133 => {
            let Value::Ring(allocation) = read(1)? else {
                return Err(reject(pc, "ring release argument"));
            };
            if allocation.nullable
                || allocation.fixed != 0
                || allocation.offset.exact() != Some(0)
            {
                return Err(reject(
                    pc,
                    "ring release requires original live pointer",
                ));
            }
            anything(read(2)?)?;
            if !state.references.remove(&allocation.identity) {
                return Err(reject(pc, "released ring reference"));
            }
            release(state, allocation.identity, profile.privileged);
            Value::Unset
        }
        _ => unreachable!(),
    };
    state.regs[1..6].fill(Value::Unset);
    state.regs[0] = returned;
    Ok(())
}

fn release(state: &mut State, identity: usize, privileged: bool) {
    let replace = |value: &mut Value| {
        if matches!(*value, Value::Ring(a) if a.identity == identity) {
            *value = if privileged {
                Value::Scalar(None)
            } else {
                Value::Unset
            };
            true
        } else {
            false
        }
    };
    for value in &mut state.regs {
        replace(value);
    }
    for frame in &mut state.frames {
        for value in &mut frame.saved {
            replace(value);
        }
        for (&at, value) in &mut frame.spills {
            if replace(value) {
                frame.stack[at..at + 8].fill(256);
                frame.zero_bytes[at..at + 8].fill(false);
                frame.scalar_slots.remove(&at);
            }
        }
    }
}

pub(super) fn read_memory(
    state: &State,
    pointer: Value,
    size: usize,
    profile: Profile,
    maps: &[MapInfo],
    stack_depths: &mut [usize],
) -> Result<(), Decision> {
    let pc = state.pc;
    if let Some((frame, fixed, offset)) = pointer.stack_address() {
        if offset.exact().is_none() && !profile.privileged {
            return Err(reject(pc, "variable helper stack offset privilege"));
        }
        let (lo, hi) = offset.displaced(fixed).signed_bounds();
        if lo < -512 || hi >= 0 || size > 512 || hi > -(size as i64) {
            return Err(reject(pc, "helper stack memory bounds"));
        }
        let frame = &state.frames[frame];
        if !profile.privileged && -lo as usize > frame.allocated_stack {
            return Err(reject(pc, "helper stack allocation extent"));
        }
        stack_depths[frame.function] =
            stack_depths[frame.function].max((-lo) as usize);
        let start = (512 + lo) as usize;
        let end = (512 + hi) as usize + size;
        if frame.stack[start..end]
            .iter()
            .any(|&byte| byte >= super::irq::SLOT)
        {
            return Err(reject(pc, "opaque stack helper memory read"));
        }
        if !profile.privileged
            && (frame.stack[start..end].contains(&257)
                || frame.spills.iter().any(|(&at, value)| {
                    at < end && at + 8 > start && value.scalar().is_none()
                }))
        {
            return Err(reject(pc, "helper stack initialization"));
        }
        return Ok(());
    }
    if let Some((map, fixed, offset)) = pointer.map_address() {
        let mut byte_profile = profile;
        byte_profile.flags &= !1;
        return super::map_range_access(
            pc,
            &maps[map],
            fixed,
            offset,
            size,
            false,
            byte_profile,
            None,
        )
        .map(|_| ());
    }
    match pointer {
        Value::Memory(region) if !region.untrusted => {
            region.access(pc, 0, size, false, false)
        }
        Value::Ring(allocation) => allocation.access(pc, 0, size, false),
        Value::Context(_) => {
            Err(reject(pc, "helper context memory conversion"))
        }
        _ => Err(reject(pc, "ring output memory argument")),
    }
}
