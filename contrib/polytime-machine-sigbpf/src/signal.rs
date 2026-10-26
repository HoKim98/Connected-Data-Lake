// SPDX-License-Identifier: GPL-2.0-or-later
//! Bounded symbolic execution of the Linux scalar callback image.
//!
//! The engine uses `core` and caller-owned allocation, including its path
//! states and iterative decision-diagram traversal stack.

use super::types::{Gate, Options, Outcome, Rule, CIRCUIT_INPUT_WIRES};
use core::{
    alloc::Layout,
    ops::{Deref, DerefMut},
    ptr::NonNull,
};

const SCALAR: u8 = 1;
const CONTEXT: u8 = 2;
const STACK: u8 = 3;
const AND: u32 = 0;
const OR: u32 = 1;
const XOR: u32 = 2;
const VARIABLES: usize = 5 * 64;

/// Supplies admission memory and a periodic cancellation point.
///
/// # Safety
/// Each allocation must exclusively own at least `layout.size()` bytes with
/// `layout.align()` alignment until its matching release. Live allocations
/// must be disjoint, and release must use the original allocation and layout.
pub unsafe trait Memory {
    fn allocate(&self, layout: Layout) -> Option<NonNull<u8>>;

    /// # Safety
    /// `allocation` must be a live allocation from this instance with the
    /// original `layout`. The caller relinquishes all access to its storage.
    unsafe fn release(&self, allocation: NonNull<u8>, layout: Layout);

    /// Returns true to continue; false classifies the admission as
    /// resource-limited.
    fn checkpoint(&self) -> bool {
        true
    }
}

/// Private implementations contain only integer fields and arrays thereof.
///
/// # Safety
/// Implementations must admit all-zero storage and support bytewise copying.
unsafe trait Zero: Copy {}
// SAFETY: All bit patterns represent valid integers.
unsafe impl Zero for u8 {}
// SAFETY: All bit patterns represent valid integers.
unsafe impl Zero for u32 {}

struct Buffer<'a, T: Zero, M: Memory + ?Sized> {
    pointer: NonNull<T>,
    count: usize,
    layout: Layout,
    memory: &'a M,
}

impl<'a, T: Zero, M: Memory + ?Sized> Buffer<'a, T, M> {
    fn new(count: usize, memory: &'a M) -> Option<Self> {
        let layout = Layout::array::<T>(count).ok()?;
        if layout.size() == 0 {
            return None;
        }
        let allocation = memory.allocate(layout)?;
        // SAFETY: Memory supplies exclusive, aligned storage of this size.
        // Zero's private implementations admit zero initialization.
        unsafe {
            allocation.as_ptr().write_bytes(0, layout.size());
        }
        Some(Self {
            pointer: allocation.cast(),
            count,
            layout,
            memory,
        })
    }

    fn copy_element(&mut self, source: usize, destination: usize) {
        assert!(
            source < self.count
                && destination < self.count
                && source != destination
        );
        // SAFETY: Bounds establish two disjoint initialized elements. Exclusive
        // access to the buffer covers both, and T supports bytewise copying.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.pointer.as_ptr().add(source),
                self.pointer.as_ptr().add(destination),
                1,
            );
        }
    }
}

impl<T: Zero, M: Memory + ?Sized> Deref for Buffer<'_, T, M> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        // SAFETY: The allocation holds count initialized elements for this
        // borrow.
        unsafe {
            core::slice::from_raw_parts(self.pointer.as_ptr(), self.count)
        }
    }
}

impl<T: Zero, M: Memory + ?Sized> DerefMut for Buffer<'_, T, M> {
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: Exclusive buffer access supplies exclusive initialized
        // elements.
        unsafe {
            core::slice::from_raw_parts_mut(self.pointer.as_ptr(), self.count)
        }
    }
}

impl<T: Zero, M: Memory + ?Sized> Drop for Buffer<'_, T, M> {
    fn drop(&mut self) {
        // SAFETY: Buffer owns this allocation, and Drop ends all access exactly
        // once.
        unsafe {
            self.memory.release(self.pointer.cast(), self.layout);
        }
    }
}

#[derive(Copy, Clone, Default)]
struct Node {
    low: u32,
    high: u32,
    variable: u32,
}

pub struct Circuit<'a> {
    nodes: &'a [Node],
    outputs: &'a [u32],
}

impl Circuit<'_> {
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn gate(&self, index: usize) -> Option<(u32, u32, u32)> {
        if index < 2 {
            return None;
        }
        self.nodes
            .get(index)
            .map(|node| (node.variable, node.low, node.high))
    }

    pub fn outputs(&self) -> &[u32] {
        self.outputs
    }
}
#[derive(Copy, Clone, Default)]
struct Cache {
    a: u32,
    b: u32,
    result: u32,
    operation: u32,
}
#[derive(Copy, Clone, Default)]
struct Frame {
    a: u32,
    b: u32,
    variable: u32,
    high_a: u32,
    high_b: u32,
    low: u32,
    phase: u32,
}
#[derive(Copy, Clone)]
struct Word {
    bits: [u32; 64],
    offset: i32,
    kind: u8,
}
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

// SAFETY: Each structure contains only integers or arrays of integers.
unsafe impl Zero for Node {}
// SAFETY: Each structure contains only integers or arrays of integers.
unsafe impl Zero for Cache {}
// SAFETY: Each structure contains only integers or arrays of integers.
unsafe impl Zero for Frame {}
// SAFETY: Each structure contains only integers or arrays of integers.
unsafe impl Zero for Word {}
// SAFETY: Each structure contains only integers or arrays of integers.
unsafe impl Zero for State {}
// SAFETY: Each field contains only integers or arrays of integers.
unsafe impl Zero for CallFrame {}
// SAFETY: Each field contains only integers or arrays of integers.
unsafe impl Zero for StackFrame {}

impl Word {
    fn constant(&self, width: usize) -> Option<u64> {
        let mut value = 0;
        for (index, &bit) in self.bits[..width].iter().enumerate() {
            if bit > 1 {
                return None;
            }
            value |= u64::from(bit) << index;
        }
        Some(value)
    }

    fn literal(value: u64) -> Self {
        let mut word = Self {
            bits: [0; 64],
            offset: 0,
            kind: SCALAR,
        };
        for (index, bit) in word.bits.iter_mut().enumerate() {
            *bit = u32::from((value >> index) & 1 != 0);
        }
        word
    }
}

struct Engine<'a, M: Memory + ?Sized> {
    memory: &'a M,
    result: &'a mut Outcome,
    nodes: Buffer<'a, Node, M>,
    unique: Buffer<'a, u32, M>,
    cache: Buffer<'a, Cache, M>,
    frames: Buffer<'a, Frame, M>,
    landings: Buffer<'a, u8, M>,
    arguments: Buffer<'a, Word, M>,
    output: Option<Buffer<'a, u32, M>>,
    options: Options,
    used: u32,
    covered: u32,
    work: u32,
}

fn bucket(a: u32, b: u32, c: u32) -> usize {
    wide(
        a.wrapping_mul(0x9e3779b1)
            ^ b.wrapping_mul(0x85ebca6b)
            ^ c.wrapping_mul(0xc2b2ae35),
    )
}

impl<M: Memory + ?Sized> Engine<'_, M> {
    fn fail(&mut self, status: u32) -> u32 {
        if self.result.status == 0 {
            self.result.status = status;
        }
        0
    }

    fn spend(&mut self) -> bool {
        self.work += 1;
        if self.work > self.options.steps
            || (self.work & 1023 == 0 && !self.memory.checkpoint())
        {
            self.fail(3);
            return false;
        }
        true
    }

    fn node(&mut self, variable: u32, low: u32, high: u32) -> u32 {
        if low == high {
            return low;
        }
        if self.result.status != 0 || !self.spend() {
            return 0;
        }
        let mask = self.unique.len() - 1;
        let mut slot = bucket(variable, low, high) & mask;
        while self.unique[slot] != 0 {
            if !self.spend() {
                return 0;
            }
            let index = self.unique[slot];
            let node = self.nodes[wide(index)];
            if node.variable == variable && node.low == low && node.high == high
            {
                return index;
            }
            slot = (slot + 1) & mask;
        }
        if self.used == self.options.nodes {
            return self.fail(3);
        }
        let index = self.used;
        self.used += 1;
        self.nodes[wide(index)] = Node {
            variable,
            low,
            high,
        };
        self.unique[slot] = index;
        index
    }

    fn apply(&mut self, operation: u32, a: u32, b: u32) -> u32 {
        if self.result.status != 0 {
            return 0;
        }
        let mut depth = 1;
        let mut last = 0;
        self.frames[0] = Frame {
            a,
            b,
            ..Frame::default()
        };
        while depth != 0 && self.result.status == 0 {
            if !self.spend() {
                return 0;
            }
            let mut frame = self.frames[depth - 1];
            if frame.phase == 0 {
                if frame.a > frame.b {
                    core::mem::swap(&mut frame.a, &mut frame.b);
                }
                if frame.a == frame.b {
                    last = if operation == XOR { 0 } else { frame.a };
                    depth -= 1;
                    continue;
                }
                if frame.a == 0 {
                    last = if operation == AND { 0 } else { frame.b };
                    depth -= 1;
                    continue;
                }
                if frame.a == 1 && operation != XOR {
                    last = if operation == AND { frame.b } else { 1 };
                    depth -= 1;
                    continue;
                }
                let cached = self.cache[bucket(frame.a, frame.b, operation)
                    & (self.cache.len() - 1)];
                if cached.a == frame.a
                    && cached.b == frame.b
                    && cached.operation == operation
                {
                    last = cached.result;
                    depth -= 1;
                    continue;
                }
                let va = if frame.a < 2 {
                    narrow(VARIABLES)
                } else {
                    self.nodes[wide(frame.a)].variable
                };
                let vb = if frame.b < 2 {
                    narrow(VARIABLES)
                } else {
                    self.nodes[wide(frame.b)].variable
                };
                frame.variable = va.min(vb);
                let al = if va == frame.variable {
                    self.nodes[wide(frame.a)].low
                } else {
                    frame.a
                };
                let bl = if vb == frame.variable {
                    self.nodes[wide(frame.b)].low
                } else {
                    frame.b
                };
                frame.high_a = if va == frame.variable {
                    self.nodes[wide(frame.a)].high
                } else {
                    frame.a
                };
                frame.high_b = if vb == frame.variable {
                    self.nodes[wide(frame.b)].high
                } else {
                    frame.b
                };
                frame.phase = 1;
                self.frames[depth - 1] = frame;
                if depth > VARIABLES {
                    return self.fail(3);
                }
                self.frames[depth] = Frame {
                    a: al,
                    b: bl,
                    ..Frame::default()
                };
                depth += 1;
            } else if frame.phase == 1 {
                frame.low = last;
                frame.phase = 2;
                self.frames[depth - 1] = frame;
                if depth > VARIABLES {
                    return self.fail(3);
                }
                self.frames[depth] = Frame {
                    a: frame.high_a,
                    b: frame.high_b,
                    ..Frame::default()
                };
                depth += 1;
            } else {
                last = self.node(frame.variable, frame.low, last);
                let slot = bucket(frame.a, frame.b, operation)
                    & (self.cache.len() - 1);
                self.cache[slot] = Cache {
                    a: frame.a,
                    b: frame.b,
                    result: last,
                    operation,
                };
                depth -= 1;
            }
        }
        last
    }

    fn invert(&mut self, a: u32) -> u32 {
        self.apply(XOR, a, 1)
    }

    fn equal(&mut self, a: &Word, b: &Word, width: usize) -> u32 {
        let mut different = 0;
        for i in 0..width {
            let bit = self.apply(XOR, a.bits[i], b.bits[i]);
            different = self.apply(OR, different, bit);
        }
        self.invert(different)
    }

    fn less(&mut self, a: &Word, b: &Word, width: usize, signed: bool) -> u32 {
        let mut result = 0;
        for i in 0..width {
            let mut av = a.bits[i];
            let mut bv = b.bits[i];
            if signed && i == width - 1 {
                av = self.invert(av);
                bv = self.invert(bv);
            }
            let different = self.apply(XOR, av, bv);
            let same = self.invert(different);
            let negated = self.invert(av);
            let lower = self.apply(AND, negated, bv);
            let carried = self.apply(AND, same, result);
            result = self.apply(OR, lower, carried);
        }
        result
    }

    fn add(&mut self, a: &mut Word, b: &Word, width: usize, subtract: bool) {
        if let (Some(left), Some(right)) =
            (a.constant(width), b.constant(width))
        {
            let result = if subtract {
                left.wrapping_sub(right)
            } else {
                left.wrapping_add(right)
            };
            *a = Word::literal(result);
            a.bits[width..].fill(0);
            return;
        }
        let mut carry = u32::from(subtract);
        for i in 0..width {
            let av = a.bits[i];
            let bv = if subtract {
                self.invert(b.bits[i])
            } else {
                b.bits[i]
            };
            let x = self.apply(XOR, av, bv);
            a.bits[i] = self.apply(XOR, x, carry);
            let generated = self.apply(AND, av, bv);
            let propagated = self.apply(AND, x, carry);
            carry = self.apply(OR, generated, propagated);
        }
    }

    fn select(
        &mut self,
        condition: u32,
        yes: &Word,
        no: &Word,
        width: usize,
    ) -> Word {
        if condition == 0 {
            return *no;
        }
        if condition == 1 {
            return *yes;
        }
        let mut result = Word::literal(0);
        let other = self.invert(condition);
        for i in 0..width {
            let taken = self.apply(AND, condition, yes.bits[i]);
            let kept = self.apply(AND, other, no.bits[i]);
            result.bits[i] = self.apply(OR, taken, kept);
        }
        result
    }

    fn negate_if(
        &mut self,
        value: &Word,
        condition: u32,
        width: usize,
    ) -> Word {
        if condition == 0 {
            return *value;
        }
        let mut negated = Word::literal(0);
        self.add(&mut negated, value, width, true);
        self.select(condition, &negated, value, width)
    }

    fn divide(
        &mut self,
        dividend: &Word,
        divisor: &Word,
        width: usize,
        signed: bool,
        remainder: bool,
    ) -> Word {
        let dividend_sign = if signed { dividend.bits[width - 1] } else { 0 };
        let divisor_sign = if signed { divisor.bits[width - 1] } else { 0 };
        let numerator = self.negate_if(dividend, dividend_sign, width);
        let denominator = self.negate_if(divisor, divisor_sign, width);
        let mut quotient = Word::literal(0);
        let mut residual = Word::literal(0);
        for i in (0..width).rev() {
            let carry = residual.bits[width - 1];
            residual.bits.copy_within(0..width - 1, 1);
            residual.bits[0] = numerator.bits[i];
            let smaller = self.less(&residual, &denominator, width, false);
            let enough = self.invert(smaller);
            let subtract = self.apply(OR, carry, enough);
            let mut reduced = residual;
            self.add(&mut reduced, &denominator, width, true);
            residual = self.select(subtract, &reduced, &residual, width);
            quotient.bits[i] = subtract;
            if self.result.status != 0 {
                return Word::literal(0);
            }
        }
        let zero = Word::literal(0);
        let division_by_zero = self.equal(divisor, &zero, width);
        let (magnitude, sign, fallback) = if remainder {
            (residual, dividend_sign, *dividend)
        } else {
            (quotient, self.apply(XOR, dividend_sign, divisor_sign), zero)
        };
        let result = self.negate_if(&magnitude, sign, width);
        self.select(division_by_zero, &fallback, &result, width)
    }

    fn assignment(&mut self, mut bad: u32, output: &Word) {
        let mut values = [0u8; VARIABLES];
        while bad > 1 {
            let node = self.nodes[wide(bad)];
            values[wide(node.variable)] = u8::from(node.low == 0);
            bad = if node.low == 0 { node.high } else { node.low };
        }
        for i in 0..64 {
            let mut bit = output.bits[i];
            for a in 0..5 {
                self.result.arguments[a] |= u64::from(values[i * 5 + a]) << i;
            }
            while bit > 1 {
                let node = self.nodes[wide(bit)];
                bit = if values[wide(node.variable)] == 0 {
                    node.low
                } else {
                    node.high
                };
            }
            self.result.output |= u64::from(bit) << i;
        }
    }

    fn finish(&mut self, state: &State, rules: &[Rule]) {
        self.finish_word(&state.registers[0], state.path, rules);
    }

    fn finish_word(&mut self, output: &Word, path: u32, rules: &[Rule]) {
        if output.kind != SCALAR {
            self.fail(2);
            return;
        }
        for (index, rule) in rules.iter().enumerate() {
            let mut condition = path;
            let mut different = 0;
            for c in &rule.conditions[..wide(rule.condition_count)] {
                for i in 0..64 {
                    if (c.mask >> i) & 1 != 0 {
                        let bit = self.arguments[wide(c.argument)].bits[i];
                        let selected = if (c.value >> i) & 1 == 0 {
                            self.invert(bit)
                        } else {
                            bit
                        };
                        condition = self.apply(AND, condition, selected);
                    }
                }
            }
            for i in 0..64 {
                let mut bit = u32::from((rule.expected >> i) & 1 != 0);
                for p in &rule.projections[..wide(rule.projection_count)] {
                    let source = i + wide(p.shift);
                    if source < 64 && (p.mask >> i) & 1 != 0 {
                        let projected = if p.value == 5 {
                            output.bits[source]
                        } else {
                            self.arguments[wide(p.value)].bits[source]
                        };
                        bit = self.apply(XOR, bit, projected);
                    }
                }
                different = self.apply(OR, different, bit);
            }
            different = self.apply(AND, condition, different);
            if self.result.status != 0 {
                return;
            }
            if different != 0 {
                self.result.rule = narrow(index);
                self.assignment(different, output);
                self.fail(1);
                return;
            }
        }
        self.covered = self.apply(OR, self.covered, path);
        if self.output.is_some() {
            for bit in 0..64 {
                let previous = self.output.as_ref().unwrap()[bit];
                let taken = self.apply(AND, path, output.bits[bit]);
                let combined = self.apply(OR, previous, taken);
                self.output.as_mut().unwrap()[bit] = combined;
            }
        }
    }

    fn circuit(&mut self, gates: &[Gate], outputs: &[u32; 64]) -> Option<Word> {
        let count = CIRCUIT_INPUT_WIRES.checked_add(gates.len())?;
        let mut wires = Buffer::<u32, M>::new(count, self.memory)?;
        wires[1] = 1;
        for argument in 0..5 {
            let start = 2 + argument * 64;
            wires[start..start + 64]
                .copy_from_slice(&self.arguments[argument].bits);
        }
        for (index, gate) in gates.iter().enumerate() {
            self.result.instruction = narrow(index);
            self.result.steps += 1;
            if self.result.steps > self.options.steps {
                self.fail(3);
                return None;
            }
            if !self.spend() {
                return None;
            }
            let at = CIRCUIT_INPUT_WIRES + index;
            if [gate.condition, gate.when_clear, gate.when_set]
                .iter()
                .any(|&wire| wide(wire) >= at)
            {
                self.fail(4);
                return None;
            }
            let condition = wires[wide(gate.condition)];
            let clear = wires[wide(gate.when_clear)];
            let set = wires[wide(gate.when_set)];
            wires[at] = if condition == 0 || clear == set {
                clear
            } else if condition == 1 {
                set
            } else if {
                let node = self.nodes[wide(condition)];
                node.low == 0
                    && node.high == 1
                    && (clear < 2
                        || self.nodes[wide(clear)].variable > node.variable)
                    && (set < 2
                        || self.nodes[wide(set)].variable > node.variable)
            } {
                // A variable above both child functions already forms an
                // ordered decision node. Interning it directly preserves the
                // complete function and avoids constructing its two products.
                self.node(self.nodes[wide(condition)].variable, clear, set)
            } else {
                let other = self.invert(condition);
                let kept = self.apply(AND, other, clear);
                let taken = self.apply(AND, condition, set);
                self.apply(OR, kept, taken)
            };
            if self.result.status != 0 {
                return None;
            }
        }
        let mut output = Word::literal(0);
        for (bit, &wire) in outputs.iter().enumerate() {
            let Some(&value) = wires.get(wide(wire)) else {
                self.fail(4);
                return None;
            };
            output.bits[bit] = value;
        }
        Some(output)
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
            let offset = i64::from(a.offset)
                + if operation == 0x10 {
                    -i64::from(imm)
                } else {
                    i64::from(imm)
                };
            if (a.kind != CONTEXT && !(STACK..STACK + 8).contains(&a.kind))
                || width != 64
                || code & 8 != 0
                || (operation != 0 && operation != 0x10)
                || !(-512..=40).contains(&offset)
            {
                self.fail(2);
                return false;
            }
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

    fn walk(&mut self, image: &[u8], rules: &[Rule]) {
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

/// Widens a 32-bit engine value to an index; every Linux target holds it.
fn wide(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// Narrows an index to a 32-bit engine field. A value past the field reads
/// as its largest value, which the engine bounds then classify.
fn narrow(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn read32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn well_formed(image: &[u8], rules: &[Rule], options: Options) -> bool {
    if image.is_empty()
        || !image.len().is_multiple_of(8)
        || image.len() / 8 > 65536
    {
        return false;
    }
    parameters(rules, options)
}

fn parameters(rules: &[Rule], options: Options) -> bool {
    if rules.is_empty()
        || rules.len() > 64
        || !(512..=1048576).contains(&options.nodes)
        || !(1..=1024).contains(&options.paths)
        || !(1..=10000000).contains(&options.steps)
        || options.reserved != 0
    {
        return false;
    }
    rules.iter().all(|rule| {
        rule.condition_count <= 4
            && (1..=4).contains(&rule.projection_count)
            && rule.conditions[..wide(rule.condition_count)]
                .iter()
                .all(|c| {
                    c.argument < 5 && c.reserved == 0 && c.value & !c.mask == 0
                })
            && rule.projections[..wide(rule.projection_count)]
                .iter()
                .all(|p| p.value <= 5 && p.shift < 64)
    })
}

/// Classifies all scalar inputs using the caller's allocation and cancellation
/// policy.
pub fn admit_with<M: Memory + ?Sized>(
    image: &[u8],
    rules: &[Rule],
    options: Options,
    memory: &M,
) -> Outcome {
    analyze_with(Some(image), None, rules, options, memory, None)
}

pub fn synthesize_with<M: Memory + ?Sized>(
    image: &[u8],
    rules: &[Rule],
    options: Options,
    memory: &M,
    emit: &mut dyn FnMut(Circuit<'_>) -> bool,
) -> Outcome {
    analyze_with(Some(image), None, rules, options, memory, Some(emit))
}

/// Establishes signal relations directly over a combinational gate network.
/// All inputs range over their complete 64-bit domains.
pub fn admit_circuit_with<M: Memory + ?Sized>(
    gates: &[Gate],
    outputs: &[u32; 64],
    rules: &[Rule],
    options: Options,
    memory: &M,
) -> Outcome {
    analyze_with(None, Some((gates, outputs)), rules, options, memory, None)
}

/// Establishes signal relations and full output equality between an eBPF
/// image and a gate network. A mismatch returns a concrete input assignment;
/// rule u32::MAX identifies output equality and output holds the circuit word.
pub fn equivalent_circuit_with<M: Memory + ?Sized>(
    image: &[u8],
    gates: &[Gate],
    outputs: &[u32; 64],
    rules: &[Rule],
    options: Options,
    memory: &M,
) -> Outcome {
    analyze_with(
        Some(image),
        Some((gates, outputs)),
        rules,
        options,
        memory,
        None,
    )
}

fn analyze_with<M: Memory + ?Sized>(
    image: Option<&[u8]>,
    circuit: Option<(&[Gate], &[u32; 64])>,
    rules: &[Rule],
    options: Options,
    memory: &M,
    emit: Option<&mut dyn FnMut(Circuit<'_>) -> bool>,
) -> Outcome {
    let mut result = Outcome::default();
    if !parameters(rules, options)
        || image.is_some_and(|image| !well_formed(image, rules, options))
        || circuit.is_some_and(|(gates, _)| gates.len() > 1048576)
    {
        result.status = 4;
        return result;
    }
    fn run<M: Memory + ?Sized>(
        image: Option<&[u8]>,
        circuit: Option<(&[Gate], &[u32; 64])>,
        rules: &[Rule],
        options: Options,
        memory: &M,
        result: &mut Outcome,
        emit: Option<&mut dyn FnMut(Circuit<'_>) -> bool>,
    ) -> Option<()> {
        let count = image.map_or(1, |image| image.len() / 8);
        let slots = (wide(options.nodes) * 2).next_power_of_two();
        let mut engine = Engine {
            memory,
            result,
            nodes: Buffer::new(wide(options.nodes), memory)?,
            unique: Buffer::new(slots, memory)?,
            cache: Buffer::new(slots, memory)?,
            frames: Buffer::new(VARIABLES + 1, memory)?,
            landings: Buffer::new(count, memory)?,
            arguments: Buffer::new(5, memory)?,
            output: if emit.is_some() || circuit.is_some() {
                Some(Buffer::new(64, memory)?)
            } else {
                None
            },
            options,
            used: 2,
            covered: 0,
            work: 0,
        };
        if let Some(image) = image {
            let mut i = 0;
            while i < count {
                engine.landings[i] = 1;
                if image[i * 8] == 0x18 {
                    i += 1;
                    if i == count {
                        engine.fail(2);
                        break;
                    }
                }
                i += 1;
            }
        }
        if engine.result.status == 0 {
            for bit in 0..64 {
                for argument in 0..5 {
                    engine.arguments[argument].kind = SCALAR;
                    engine.arguments[argument].bits[bit] =
                        engine.node(narrow(bit * 5 + argument), 0, 1);
                }
            }
            if engine.result.status == 0 {
                if let Some(image) = image {
                    engine.walk(image, rules);
                }
            }
        }
        if let Some((gates, outputs)) =
            circuit.filter(|_| engine.result.status == 0)
        {
            if let Some(word) = engine.circuit(gates, outputs) {
                if image.is_some() {
                    let mut different = 0;
                    for bit in 0..64 {
                        let expected = engine.output.as_ref().unwrap()[bit];
                        let changed =
                            engine.apply(XOR, expected, word.bits[bit]);
                        different = engine.apply(OR, different, changed);
                    }
                    if engine.result.status == 0 && different != 0 {
                        engine.result.rule = u32::MAX;
                        engine.assignment(different, &word);
                        engine.fail(1);
                    }
                } else {
                    engine.result.paths = 1;
                    engine.finish_word(&word, 1, rules);
                }
            } else if engine.result.status == 0 {
                engine.fail(3);
            }
        }
        engine.result.nodes = engine.used;
        if engine.result.status == 0
            && emit.is_some_and(|emit| {
                !emit(Circuit {
                    nodes: &engine.nodes[..wide(engine.used)],
                    outputs: engine.output.as_ref().unwrap(),
                })
            })
        {
            engine.fail(3);
        }
        Some(())
    }
    if run(image, circuit, rules, options, memory, &mut result, emit).is_none()
    {
        result.status = 3;
    }
    result
}
