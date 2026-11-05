// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;

#[derive(Copy, Clone)]
struct State {
    next: u32,
    pc: u32,
    path: u32,
    registers: [Word; 11],
    depth: u8,
    calls: [CallFrame; 8],
    stacks: [StackFrame; 8],
}
#[derive(Copy, Clone)]
struct CallFrame {
    pc: u32,
    function: u32,
    preserved: [Word; 4],
}
#[derive(Copy, Clone)]
struct StackFrame {
    stack: [[u32; 8]; 512],
    initialized: [u8; 512],
    pointer_kind: [u8; 64],
    pointer_offset: [i32; 64],
}

// SAFETY: These private states contain integers and fixed integer arrays.
unsafe impl Zero for State {}
unsafe impl Zero for CallFrame {}
unsafe impl Zero for StackFrame {}

impl<M: Memory + ?Sized> Engine<'_, M> {
    fn finish(&mut self, state: &State, rules: &[Rule]) {
        self.finish_word(&state.registers[0], state.path, rules);
    }

    fn atomic_op(
        &mut self,
        state: &mut State,
        code: u8,
        dst: usize,
        src: usize,
        off: i16,
        imm: i32,
    ) -> bool {
        let width = match code & 0x18 {
            0 => 4,
            8 => 2,
            16 => 1,
            _ => 8,
        };
        let acquire = imm == 0x100;
        let release = imm == 0x110;
        let base = state.registers[if acquire { src } else { dst }];
        let offset = i64::from(base.offset) + i64::from(off);
        if base.kind < STACK
            || base.kind > STACK + state.depth
            || offset < -512
            || offset + i64::from(narrow(width)) > 0
            || offset % i64::from(narrow(width)) != 0
            || (acquire && dst == 10)
        {
            self.fail(2);
            return false;
        }
        if acquire || release {
            return self.memory_op(
                state,
                (code & 0x18) | if acquire { 0x61 } else { 0x63 },
                dst,
                src,
                off,
                0,
            );
        }
        if width < 4
            || !matches!(
                imm,
                0 | 1 | 0x40 | 0x41 | 0x50 | 0x51 | 0xa0 | 0xa1 | 0xe1 | 0xf1
            )
            || state.registers[src].kind != SCALAR
            || (imm == 0xf1 && state.registers[0].kind != SCALAR)
        {
            self.fail(2);
            return false;
        }
        let frame = &mut state.stacks[usize::from(base.kind - STACK)];
        let at = usize::try_from(offset + 512).unwrap_or(usize::MAX);
        if frame.initialized[at..at + width].contains(&0)
            || frame.pointer_kind[at / 8] != 0
        {
            self.fail(2);
            return false;
        }
        let mut old = Word::literal(0);
        for i in 0..width {
            old.bits[i * 8..i * 8 + 8].copy_from_slice(&frame.stack[at + i]);
        }
        let source = state.registers[src];
        let bits = width * 8;
        let mut value = old;
        match imm & !1 {
            0 => self.add(&mut value, &source, bits, false),
            0x40 | 0x50 | 0xa0 => {
                let operation = match imm & !1 {
                    0x40 => OR,
                    0x50 => AND,
                    _ => XOR,
                };
                for i in 0..bits {
                    value.bits[i] =
                        self.apply(operation, old.bits[i], source.bits[i]);
                }
            }
            0xe0 => value = source,
            0xf0 => {
                let equal = self.equal(&old, &state.registers[0], bits);
                value = self.select(equal, &source, &old, bits);
            }
            _ => unreachable!(),
        }
        if self.result.status != 0 {
            return false;
        }
        for i in 0..width {
            frame.stack[at + i].copy_from_slice(&value.bits[i * 8..i * 8 + 8]);
        }
        if imm & 1 != 0 {
            state.registers[if imm == 0xf1 { 0 } else { src }] = old;
        }
        true
    }

    fn memory_op(
        &mut self,
        state: &mut State,
        code: u8,
        dst: usize,
        src: usize,
        off: i16,
        imm: i32,
    ) -> bool {
        let class = code & 7;
        if class == 3 && code & 0xe0 == 0xc0 {
            return self.atomic_op(state, code, dst, src, off, imm);
        }
        let signed = class == 1 && code & 0xe0 == 0x80;
        if code & 0xe0 != 0x60 && !signed {
            self.fail(2);
            return false;
        }
        if (class == 2 && src != 0) || (class != 2 && imm != 0) {
            self.fail(2);
            return false;
        }
        let width = match code & 0x18 {
            0 => 4,
            8 => 2,
            16 => 1,
            _ => 8,
        };
        if signed && width == 8 {
            self.fail(2);
            return false;
        }
        let base = &state.registers[if class == 1 { src } else { dst }];
        let offset = i64::from(base.offset) + i64::from(off);
        if base.kind == CONTEXT
            && class == 1
            && offset >= 0
            && offset + i64::from(narrow(width)) <= 40
        {
            let at = usize::try_from(offset).unwrap_or(usize::MAX);
            let output = &mut state.registers[dst];
            *output = Word::literal(0);
            for i in 0..width {
                for j in 0..8 {
                    output.bits[i * 8 + j] = self.arguments[(at + i) / 8].bits
                        [((at + i) % 8) * 8 + j];
                }
            }
            if signed {
                let sign = output.bits[width * 8 - 1];
                output.bits[width * 8..].fill(sign);
            }
            return true;
        }
        if base.kind < STACK
            || base.kind > STACK + state.depth
            || offset < -512
            || offset + i64::from(narrow(width)) > 0
        {
            self.fail(2);
            return false;
        }
        let frame = &mut state.stacks[usize::from(base.kind - STACK)];
        let at = usize::try_from(offset + 512).unwrap_or(usize::MAX);
        if class == 1 {
            if frame.initialized[at..at + width].contains(&0) {
                self.fail(2);
                return false;
            }
            let output = &mut state.registers[dst];
            *output = Word::literal(0);
            if width == 8
                && at.is_multiple_of(8)
                && frame.pointer_kind[at / 8] != 0
            {
                output.kind = frame.pointer_kind[at / 8];
                output.offset = frame.pointer_offset[at / 8];
                return true;
            }
            for i in 0..width {
                if frame.pointer_kind[(at + i) / 8] != 0 {
                    self.fail(2);
                    return false;
                }
                output.bits[i * 8..i * 8 + 8]
                    .copy_from_slice(&frame.stack[at + i]);
            }
            if signed {
                let sign = output.bits[width * 8 - 1];
                output.bits[width * 8..].fill(sign);
            }
        } else {
            let value = if class == 2 {
                Word::literal(i64::from(imm).cast_unsigned())
            } else {
                state.registers[src]
            };
            if value.kind == 0
                || (value.kind != SCALAR
                    && (width != 8 || !at.is_multiple_of(8)))
            {
                self.fail(2);
                return false;
            }
            for i in 0..width {
                let cell = (at + i) / 8;
                if frame.pointer_kind[cell] != 0 {
                    frame.initialized[cell * 8..cell * 8 + 8].fill(0);
                    frame.pointer_kind[cell] = 0;
                }
            }
            for i in 0..width {
                frame.initialized[at + i] = 1;
                frame.stack[at + i]
                    .copy_from_slice(&value.bits[i * 8..i * 8 + 8]);
            }
            if value.kind != SCALAR {
                frame.pointer_kind[at / 8] = value.kind;
                frame.pointer_offset[at / 8] = value.offset;
            }
        }
        true
    }

    fn alu(
        &mut self,
        state: &mut State,
        code: u8,
        dst: usize,
        src: usize,
        offset: i16,
        imm: i32,
    ) -> bool {
        let source = if code & 8 != 0 {
            state.registers[src]
        } else {
            Word::literal(i64::from(imm).cast_unsigned())
        };
        let a = &mut state.registers[dst];
        let width = if code & 7 == 4 { 32 } else { 64 };
        let operation = code & 0xf0;
        if offset != 0
            && !((operation == 0x30 || operation == 0x90) && offset == 1)
            && !(operation == 0xb0
                && code & 8 != 0
                && (offset == 8
                    || offset == 16
                    || (offset == 32 && width == 64)))
        {
            self.fail(2);
            return false;
        }
        if operation == 0xd0 {
            if (code != 0xd4 && code != 0xdc && code != 0xd7)
                || a.kind != SCALAR
                || src != 0
                || ![16, 32, 64].contains(&imm)
            {
                self.fail(2);
                return false;
            }
            let original = *a;
            let n = usize::try_from(imm).unwrap_or(0);
            for i in 0..n {
                a.bits[i] = original.bits[if code & 8 != 0 || code == 0xd7 {
                    (n / 8 - 1 - i / 8) * 8 + i % 8
                } else {
                    i
                }];
            }
            a.bits[n..].fill(0);
            return true;
        }
        if (code & 8 == 0 && src != 0)
            || (code & 8 != 0 && imm != 0)
            || (operation == 0x80 && (code & 8 != 0 || imm != 0))
        {
            self.fail(2);
            return false;
        }
        if operation == 0xb0 {
            if source.kind == 0
                || ((width == 32 || offset != 0) && source.kind != SCALAR)
            {
                self.fail(2);
                return false;
            }
            *a = source;
            if offset != 0 {
                let bits = usize::try_from(offset).unwrap_or(0);
                a.bits[bits..width].fill(source.bits[bits - 1]);
            }
        } else if a.kind != SCALAR {
            if (a.kind != CONTEXT && !(STACK..STACK + 8).contains(&a.kind))
                || width != 64
                || source.kind != SCALAR
                || (operation != 0 && operation != 0x10)
            {
                self.fail(2);
                return false;
            }
            let Some(displacement) = source.constant(64) else {
                self.fail(2);
                return false;
            };
            let displacement = displacement.cast_signed();
            let offset = if operation == 0x10 {
                i64::from(a.offset).checked_sub(displacement)
            } else {
                i64::from(a.offset).checked_add(displacement)
            };
            let Some(offset) = offset.filter(|value| (-512..=40).contains(value)) else {
                self.fail(2);
                return false;
            };
            a.offset = i32::try_from(offset).unwrap_or(i32::MAX);
        } else {
            if source.kind != SCALAR {
                self.fail(2);
                return false;
            }
            match operation {
                0 | 0x10 => self.add(a, &source, width, operation == 0x10),
                0x30 | 0x90 => {
                    *a = self.divide(
                        a,
                        &source,
                        width,
                        offset == 1,
                        operation == 0x90,
                    );
                }
                0x40 | 0x50 | 0xa0 => {
                    let operation = match operation {
                        0x40 => OR,
                        0x50 => AND,
                        _ => XOR,
                    };
                    for i in 0..width {
                        a.bits[i] =
                            self.apply(operation, a.bits[i], source.bits[i]);
                    }
                }
                0x80 => {
                    let original = *a;
                    *a = Word::literal(0);
                    self.add(a, &original, width, true);
                }
                0x20 => {
                    let original = *a;
                    *a = Word::literal(0);
                    for j in 0..width {
                        let mut row = Word::literal(0);
                        for i in j..width {
                            row.bits[i] = self.apply(
                                AND,
                                original.bits[i - j],
                                source.bits[j],
                            );
                        }
                        self.add(a, &row, width, false);
                        if self.result.status != 0 {
                            return false;
                        }
                    }
                }
                0x60 | 0x70 | 0xc0 => {
                    for (j, &selected) in source
                        .bits
                        .iter()
                        .enumerate()
                        .take(if width == 64 { 6 } else { 5 })
                    {
                        let distance = 1 << j;
                        let other = self.invert(selected);
                        let original = *a;
                        for i in 0..width {
                            let moved = if operation == 0x60 {
                                if i < distance {
                                    0
                                } else {
                                    original.bits[i - distance]
                                }
                            } else if i + distance < width {
                                original.bits[i + distance]
                            } else if operation == 0xc0 {
                                original.bits[width - 1]
                            } else {
                                0
                            };
                            let taken = self.apply(AND, selected, moved);
                            let kept = self.apply(AND, other, original.bits[i]);
                            a.bits[i] = self.apply(OR, taken, kept);
                        }
                    }
                }
                _ => {
                    self.fail(2);
                    return false;
                }
            }
        }
        if width == 32 {
            a.bits[32..].fill(0);
        }
        self.result.status == 0
    }

    fn jump_condition(
        &mut self,
        a: &Word,
        b: &Word,
        operation: u8,
        width: usize,
    ) -> u32 {
        match operation {
            0x10 | 0x50 => {
                let condition = self.equal(a, b, width);
                if operation == 0x50 {
                    self.invert(condition)
                } else {
                    condition
                }
            }
            0x40 => {
                let mut condition = 0;
                for i in 0..width {
                    let bit = self.apply(AND, a.bits[i], b.bits[i]);
                    condition = self.apply(OR, condition, bit);
                }
                condition
            }
            0xa0 | 0xc0 | 0x30 | 0x70 => {
                let condition = self.less(
                    a,
                    b,
                    width,
                    operation == 0xc0 || operation == 0x70,
                );
                if operation == 0x30 || operation == 0x70 {
                    self.invert(condition)
                } else {
                    condition
                }
            }
            0x20 | 0x60 | 0xb0 | 0xd0 => {
                let condition = self.less(
                    b,
                    a,
                    width,
                    operation == 0x60 || operation == 0xd0,
                );
                if operation == 0xb0 || operation == 0xd0 {
                    self.invert(condition)
                } else {
                    condition
                }
            }
            _ => self.fail(2),
        }
    }

    pub(super) fn walk(&mut self, image: &[u8], rules: &[Rule]) {
        let Some(mut states) =
            Buffer::<State, M>::new(wide(self.options.paths), self.memory)
        else {
            self.fail(3);
            return;
        };
        states[0].path = 1;
        states[0].registers[1].kind = CONTEXT;
        states[0].registers[10].kind = STACK;
        self.result.paths = 1;
        let mut pending = 1;
        let mut used = 1;
        let mut free = 0;
        let count = image.len() / 8;
        while pending != 0 && self.result.status == 0 {
            let index = wide(pending) - 1;
            pending = states[index].next;
            while states[index].path != 0 && self.result.status == 0 {
                let state = &mut states[index];
                let pc = wide(state.pc);
                if pc >= count || self.landings[pc] == 0 {
                    self.fail(2);
                    break;
                }
                self.result.instruction = state.pc;
                self.result.steps += 1;
                if self.result.steps > self.options.steps {
                    self.fail(3);
                    break;
                }
                if !self.spend() {
                    break;
                }
                let p = &image[pc * 8..];
                let code = p[0];
                let dst = usize::from(p[1] & 15);
                let src = usize::from(p[1] >> 4);
                let class = code & 7;
                let operation = code & 0xf0;
                let offset = i16::from_le_bytes([p[2], p[3]]);
                let immediate = read32(&p[4..]).cast_signed();
                if dst >= 11
                    || src >= 11
                    || (dst == 10
                        && (code == 0x18
                            || class == 1
                            || class == 4
                            || class == 7))
                {
                    self.fail(2);
                    break;
                }
                if code == 0x18 {
                    if src != 0
                        || offset != 0
                        || pc + 1 >= count
                        || read32(&p[8..]) != 0
                    {
                        self.fail(2);
                        break;
                    }
                    state.registers[dst] = Word::literal(
                        u64::from(read32(&p[4..]))
                            | u64::from(read32(&p[12..])) << 32,
                    );
                    state.pc += 2;
                } else if (1..=3).contains(&class) {
                    if !self.memory_op(state, code, dst, src, offset, immediate)
                    {
                        break;
                    }
                    state.pc += 1;
                } else if class == 4 || class == 7 {
                    if !self.alu(state, code, dst, src, offset, immediate) {
                        self.fail(2);
                        break;
                    }
                    state.pc += 1;
                } else if class == 5 || class == 6 {
                    if code == 0x85 && src == 1 && dst == 0 && offset == 0 {
                        let target = i64::try_from(pc).unwrap_or(i64::MAX)
                            + 1
                            + i64::from(immediate);
                        let depth = usize::from(state.depth);
                        if depth == 7
                            || target <= 0
                            || target
                                >= i64::try_from(count).unwrap_or(i64::MAX)
                            || self.landings
                                [usize::try_from(target).unwrap_or(usize::MAX)]
                                == 0
                            || state.calls[..depth]
                                .iter()
                                .any(|call| i64::from(call.function) == target)
                        {
                            self.fail(2);
                            break;
                        }
                        state.calls[depth].pc = state.pc + 1;
                        state.calls[depth].function =
                            u32::try_from(target).unwrap_or(u32::MAX);
                        state.calls[depth]
                            .preserved
                            .copy_from_slice(&state.registers[6..10]);
                        state.depth += 1;
                        let frame = &mut state.stacks[depth + 1];
                        frame.initialized.fill(0);
                        frame.pointer_kind.fill(0);
                        state.registers[0].kind = 0;
                        state.registers[10].kind = STACK + state.depth;
                        state.registers[10].offset = 0;
                        state.pc = u32::try_from(target).unwrap_or(u32::MAX);
                        continue;
                    }
                    if code == 0x95 {
                        if dst != 0 || src != 0 || offset != 0 || immediate != 0
                        {
                            self.fail(2);
                            break;
                        }
                        if state.depth != 0 {
                            let depth = usize::from(state.depth);
                            let expired = STACK + state.depth;
                            if state.registers[0].kind == expired
                                || state.stacks[..depth].iter().any(|frame| {
                                    frame.pointer_kind.contains(&expired)
                                })
                            {
                                self.fail(2);
                                break;
                            }
                            let saved = &state.calls[depth - 1];
                            state.pc = saved.pc;
                            state.registers[6..10]
                                .copy_from_slice(&saved.preserved);
                            for register in &mut state.registers[1..6] {
                                register.kind = 0;
                            }
                            state.depth -= 1;
                            state.registers[10].kind = STACK + state.depth;
                            state.registers[10].offset = 0;
                            continue;
                        }
                        self.finish(state, rules);
                        break;
                    }
                    if operation == 0x80 || operation == 0x90 {
                        self.fail(2);
                        break;
                    }
                    let displacement = if code == 0x06 {
                        i64::from(immediate)
                    } else {
                        i64::from(offset)
                    };
                    let target = i64::from(state.pc) + 1 + displacement;
                    if target < 0
                        || target >= i64::try_from(count).unwrap_or(i64::MAX)
                    {
                        self.fail(2);
                        break;
                    }
                    let target = usize::try_from(target).unwrap_or(usize::MAX);
                    if self.landings[target] == 0 {
                        self.fail(2);
                        break;
                    }
                    if operation == 0 {
                        if dst != 0
                            || src != 0
                            || !((code == 0x05 && immediate == 0)
                                || (code == 0x06 && offset == 0))
                        {
                            self.fail(2);
                            break;
                        }
                        state.pc = narrow(target);
                        continue;
                    }
                    if (code & 8 == 0 && src != 0)
                        || (code & 8 != 0 && immediate != 0)
                    {
                        self.fail(2);
                        break;
                    }
                    let b = if code & 8 != 0 {
                        state.registers[src]
                    } else {
                        Word::literal(i64::from(immediate).cast_unsigned())
                    };
                    let a = &state.registers[dst];
                    let condition = if a.kind == SCALAR && b.kind == SCALAR {
                        self.jump_condition(
                            a,
                            &b,
                            operation,
                            if class == 6 { 32 } else { 64 },
                        )
                    } else if class == 5
                        && (operation == 0x10 || operation == 0x50)
                        && a.kind == b.kind
                        && (a.kind == CONTEXT
                            || (STACK..=STACK + state.depth).contains(&a.kind))
                    {
                        u32::from((a.offset == b.offset) == (operation == 0x10))
                    } else {
                        self.fail(2);
                        break;
                    };
                    let taken = self.apply(AND, state.path, condition);
                    let inverted = self.invert(condition);
                    let rest = self.apply(AND, state.path, inverted);
                    if self.result.status != 0 {
                        break;
                    }
                    if taken != 0 && rest != 0 {
                        self.result.paths += 1;
                        let fork = if free != 0 {
                            let fork = wide(free) - 1;
                            free = states[fork].next;
                            fork
                        } else {
                            if used == wide(self.options.paths) {
                                self.fail(3);
                                break;
                            }
                            let fork = used;
                            used += 1;
                            fork
                        };
                        states.copy_element(index, fork);
                        states[fork].pc = narrow(target);
                        states[fork].path = taken;
                        states[fork].next = pending;
                        pending = narrow(fork + 1);
                    } else if taken != 0 {
                        state.pc = narrow(target);
                        state.path = taken;
                        continue;
                    }
                    states[index].pc += 1;
                    states[index].path = rest;
                } else {
                    self.fail(2);
                    break;
                }
            }
            states[index].next = free;
            free = narrow(index + 1);
        }
        if self.result.status == 0 && self.covered != 1 {
            self.fail(2);
        }
    }
}
