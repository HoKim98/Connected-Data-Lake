// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;

impl<M: Memory + ?Sized> Engine<'_, M> {
    pub(crate) fn node(&mut self, variable: u32, low: u32, high: u32) -> u32 {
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

    pub(crate) fn apply(&mut self, operation: u32, a: u32, b: u32) -> u32 {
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

    pub(crate) fn invert(&mut self, a: u32) -> u32 {
        self.apply(XOR, a, 1)
    }

    pub(crate) fn equal(&mut self, a: &Word, b: &Word, width: usize) -> u32 {
        let mut different = 0;
        for i in 0..width {
            let bit = self.apply(XOR, a.bits[i], b.bits[i]);
            different = self.apply(OR, different, bit);
        }
        self.invert(different)
    }

    pub(crate) fn less(
        &mut self,
        a: &Word,
        b: &Word,
        width: usize,
        signed: bool,
    ) -> u32 {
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

    pub(crate) fn add(
        &mut self,
        a: &mut Word,
        b: &Word,
        width: usize,
        subtract: bool,
    ) {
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

    pub(crate) fn select(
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

    pub(crate) fn negate_if(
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

    pub(crate) fn divide(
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
}
