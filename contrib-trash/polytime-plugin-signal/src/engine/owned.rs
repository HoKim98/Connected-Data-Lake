// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;

const OWNED: u8 = STACK + 8;

#[derive(Copy, Clone)]
struct State {
    next: u32,
    pc: u32,
    path: u32,
    registers: [Word; 11],
    depth: u8,
    calls: [CallFrame; 8],
    stacks: [StackFrame; 8],
    frame: [Word; 256],
    phase: u8,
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
    fn frame_finish(&mut self, state: &State, rules: &[Rule]) {
        self.finish_word(&state.registers[0], state.path, rules);
    }

    fn frame_atomic(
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
            return self.frame_memory(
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

    fn frame_memory(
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
            return self.frame_atomic(state, code, dst, src, off, imm);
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
        let base = state.registers[if class == 1 { src } else { dst }];
        if base.kind == OWNED {
            return self.frame_access(state, base, code, dst, src, off, imm);
        }
        let offset = i64::from(base.offset) + i64::from(off);
        if base.kind == CONTEXT
            && class == 1
            && offset == 0 && width == 8
        {
            state.registers[dst] = Word::literal(0);
            state.registers[dst].kind = OWNED;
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
                if output.kind == OWNED {
                    for i in 0..width {
                        output.bits[i * 8..i * 8 + 8].copy_from_slice(&frame.stack[at + i]);
                    }
                }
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

    fn frame_alu(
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
        } else if a.kind == OWNED {
            if width != 64 || source.kind != SCALAR || !matches!(operation, 0 | 0x10) {
                self.fail(2); return false;
            }
            self.add(a, &source, 64, operation == 0x10);
            a.kind = OWNED;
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

    fn frame_condition(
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

    pub(super) fn walk_frame(&mut self, images: [&[u8]; 2], rules: &[Rule]) {
        let Some(mut states) =
            Buffer::<State, M>::new(wide(self.options.paths), self.memory)
        else {
            self.fail(3);
            return;
        };
        let input_words = self.arguments.len();
        for word in &mut states[0].frame { *word = Word::literal(0); }
        states[0].frame[..input_words].copy_from_slice(&self.arguments);
        states[0].path = 1;
        states[0].registers[1].kind = CONTEXT;
        states[0].registers[10].kind = STACK;
        self.result.paths = 1;
        let mut pending = 1;
        let mut used = 1;
        let mut free = 0;
        let counts = [images[0].len() / 8, images[1].len() / 8];
        let mut simplified = 0;
        let mut constants = Buffer::<u8, M>::new(input_words * 64, self.memory).unwrap();
        while pending != 0 && self.result.status == 0 {
            let index = wide(pending) - 1;
            pending = states[index].next;
            while states[index].path != 0 && self.result.status == 0 {
                if self.used >= self.collect_at {
                    if !self.frame_collect(&mut states[..used]) { break; }
                    simplified = 0;
                }
                let state = &mut states[index];
                if simplified != state.path {
                    let Some(choices) = self.constants(state.path) else { self.fail(3); break; };
                    constants.copy_from_slice(&choices);
                    simplified = state.path;
                }
                let phase = usize::from(state.phase);
                let image = images[phase];
                let count = counts[phase];
                let origin = if phase == 0 { 0 } else { counts[0] };
                let pc = wide(state.pc);
                if pc >= count || self.landings[origin + pc] == 0 {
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
                let reads = if code == 0x18 { [11, 11] }
                    else if code == 0x95 { [0, 0] }
                    else if (class == 4 || class == 7) && operation == 0xb0 {
                        if code & 8 != 0 { [src, src] } else { [11, 11] }
                    }
                    else if (class == 5 || class == 6) && matches!(operation, 0x00 | 0x80) { [11, 11] }
                    else if class == 1 { [src, src] }
                    else if class == 2 { [dst, dst] }
                    else if class == 3 || code & 8 != 0 { [dst, src] }
                    else { [dst, dst] };
                for (ordinal, register) in reads.into_iter().enumerate() {
                    if register == 11 || (ordinal == 1 && register == reads[0]) { continue; }
                    let register = &mut state.registers[register];
                    if register.kind == SCALAR || register.kind == OWNED {
                        for bit in &mut register.bits {
                            if *bit > 1 { *bit = self.constant_cofactor(*bit, state.path, &constants); }
                        }
                    }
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
                    if !self.frame_memory(state, code, dst, src, offset, immediate)
                    {
                        break;
                    }
                    state.pc += 1;
                } else if class == 4 || class == 7 {
                    if !self.frame_alu(state, code, dst, src, offset, immediate) {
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
                                [origin + usize::try_from(target).unwrap_or(usize::MAX)]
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
                        if state.phase == 0 {
                            state.phase = 1;
                            state.pc = 0;
                            for register in &mut state.registers { *register = Word::literal(0); register.kind = 0; }
                            state.registers[1].kind = CONTEXT;
                            state.registers[10].kind = STACK;
                            for stack in &mut state.stacks {
                                stack.initialized.fill(0);
                                stack.pointer_kind.fill(0);
                            }
                            continue;
                        }
                        self.frame_finish(state, rules);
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
                    if self.landings[origin + target] == 0 {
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
                        self.frame_condition(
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
                    let has_taken = self.possible(state.path, condition, true);
                    let has_rest = self.possible(state.path, condition, false);
                    if has_taken && has_rest && target == pc + 2 {
                        let next = &image[(pc + 1) * 8..];
                        let to = usize::from(next[1] & 15);
                        let from = usize::from(next[1] >> 4);
                        if matches!(next[0], 0xb7 | 0xb4 | 0xbf | 0xbc)
                            && to < 10 && from < 11 && next[2..4] == [0,0]
                            && if next[0] & 8 != 0 { next[4..8] == [0,0,0,0] } else { from == 0 }
                        {
                            let before = state.registers[to];
                            let alternate = if next[0] & 8 != 0 { state.registers[from] }
                                else { Word::literal(i64::from(read32(&next[4..]).cast_signed()).cast_unsigned()) };
                            if before.kind == SCALAR && alternate.kind == SCALAR {
                                let mut alternate = alternate;
                                if next[0] & 7 == 4 { alternate.bits[32..].fill(0); }
                                state.registers[to] = self.select(condition, &before, &alternate, 64);
                                state.pc += 2;
                                continue;
                            }
                        }
                    }
                    let taken = if has_taken && has_rest { self.apply(AND, state.path, condition) }
                        else if has_taken { state.path } else { 0 };
                    let rest = if has_taken && has_rest {
                        let inverted = self.invert(condition);
                        self.apply(AND, state.path, inverted)
                    } else if has_rest { state.path } else { 0 };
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
            states[index].path = 0;
            states[index].next = free;
            free = narrow(index + 1);
        }
        if self.result.status == 0 && self.covered != 1 {
            self.fail(2);
        }
    }
}

impl<M: Memory + ?Sized> Engine<'_, M> {
    fn frame_access(
        &mut self, state: &mut State, base: Word, code: u8,
        dst: usize, src: usize, offset: i16, immediate: i32,
    ) -> bool {
        let class = code & 7;
        let width = match code & 0x18 { 0 => 4, 8 => 2, 16 => 1, _ => 8 };
        let signed = class == 1 && code & 0xe0 == 0x80;
        let mut address = base;
        address.kind = SCALAR;
        self.add(&mut address, &Word::literal(i64::from(offset).cast_unsigned()), 64, false);
        let value = if class == 2 {
            Word::literal(i64::from(immediate).cast_unsigned())
        } else { state.registers[src] };
        if class != 1 && (state.phase != 0 || value.kind != SCALAR) {
            self.fail(2); return false;
        }
        let input_bytes = self.arguments.len() * 8;
        let bytes = input_bytes * 2;
        let mut result = Word::literal(0);
        if let Some(at) = address.constant(64) {
            if at > (bytes - width) as u64 || (class != 1 && at < input_bytes as u64) {
                self.fail(2); return false;
            }
            let at = at as usize;
            for bit in 0..width * 8 {
                let cell = (at * 8 + bit) / 64;
                let position = (at * 8 + bit) % 64;
                if class == 1 { result.bits[bit] = state.frame[cell].bits[position]; }
                else { state.frame[cell].bits[position] = value.bits[bit]; }
            }
            if class == 1 {
                if signed { let sign = result.bits[width * 8 - 1]; result.bits[width * 8..].fill(sign); }
                state.registers[dst] = result;
            }
            return self.result.status == 0;
        }
        let mut covered = 0;
        let mut fixed = 0_u64;
        let mut literal = 0_u64;
        for (bit, &node) in address.bits.iter().enumerate() {
            if node < 2 { fixed |= 1_u64 << bit; literal |= u64::from(node) << bit; }
        }
        for at in if class == 1 { 0 } else { input_bytes }..=bytes - width {
            if (at as u64 & fixed) != literal { continue; }
            let condition = self.equal(&address, &Word::literal(at as u64), 64);
            if !self.possible(state.path, condition, true) { continue; }
            covered = self.apply(OR, covered, condition);
            for bit in 0..width * 8 {
                let cell = (at * 8 + bit) / 64;
                let position = (at * 8 + bit) % 64;
                if class == 1 {
                    let selected = self.apply(AND, condition, state.frame[cell].bits[position]);
                    result.bits[bit] = self.apply(OR, result.bits[bit], selected);
                } else {
                    let old = state.frame[cell].bits[position];
                    let changed = self.apply(XOR, old, value.bits[bit]);
                    let selected = self.apply(AND, condition, changed);
                    state.frame[cell].bits[position] = self.apply(XOR, old, selected);
                }
            }
        }
        if self.possible(state.path, covered, false) {
            self.fail(2); return false;
        }
        if class == 1 {
            if signed { let sign = result.bits[width * 8 - 1]; result.bits[width * 8..].fill(sign); }
            state.registers[dst] = result;
        }
        self.result.status == 0
    }

    fn frame_roots(states: &mut [State], mut root: impl FnMut(&mut u32)) {
        for state in states.iter_mut().filter(|state| state.path != 0) {
            root(&mut state.path);
            for word in &mut state.registers {
                if word.kind == SCALAR || word.kind == OWNED {
                    for bit in &mut word.bits { root(bit); }
                }
            }
            for call in &mut state.calls[..usize::from(state.depth)] {
                for word in &mut call.preserved {
                    if word.kind == SCALAR || word.kind == OWNED {
                        for bit in &mut word.bits { root(bit); }
                    }
                }
            }
            for stack in &mut state.stacks[..=usize::from(state.depth)] {
                for (byte, &initialized) in stack.stack.iter_mut().zip(&stack.initialized) {
                    if initialized != 0 { for bit in byte { root(bit); } }
                }
            }
            for word in &mut state.frame {
                for bit in &mut word.bits { root(bit); }
            }
        }
    }

    fn frame_collect(&mut self, states: &mut [State]) -> bool {
        let mut count = 0;
        Self::frame_roots(states, |_| count += 1);
        let Some(mut roots) = Buffer::<u32, M>::new(count, self.memory) else {
            self.fail(3); return false;
        };
        let mut position = 0;
        Self::frame_roots(states, |root| { roots[position] = *root; position += 1; });
        if !self.collect(&mut roots) { return false; }
        position = 0;
        Self::frame_roots(states, |root| { *root = roots[position]; position += 1; });
        true
    }
}

pub(super) fn admit<M: Memory + ?Sized>(
    images: [&[u8]; 2], inputs: usize, ordering: &[u16],
    options: Options, memory: &M, result: &mut Outcome,
    assigned: &mut dyn FnMut(&[u64]),
) -> Option<()> {
    if !(1..=128).contains(&inputs) || images.iter().any(|image|
        image.is_empty() || image.len() % 8 != 0 || image.len() / 8 > 65536)
    {
        result.status = 4; return Some(());
    }
    let mut rule = Rule::default();
    rule.projection_count = 1;
    rule.projections[0].value = inputs as u32;
    rule.projections[0].mask = u64::MAX;
    rule.expected = 1;
    if !frame_parameters(&[rule], options, inputs, 1) {
        result.status = 4; return Some(());
    }
    let count = images.iter().map(|image| image.len() / 8).sum();
    let mut engine = Engine::with_arguments(memory, result, options, count, false, inputs)?;
    engine.order_inputs(ordering)?;
    let mut origin = 0;
    for image in images {
        let count = image.len() / 8;
        let mut position = 0;
        while position < count {
            engine.landings[origin + position] = 1;
            if image[position * 8] == 0x18 {
                position += 1;
                if position == count { engine.fail(2); break; }
            }
            position += 1;
        }
        origin += count;
    }
    if engine.result.status == 0 {
        engine.inputs();
        engine.walk_frame(images, &[rule]);
    }
    engine.result.nodes = engine.peak;
    if let Some(values) = engine.assignment.as_ref() { assigned(values); }
    Some(())
}
