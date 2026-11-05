// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;

fn mask(width: usize) -> u64 {
    u64::MAX >> (64 - width)
}

fn formed(mut word: Word, open: u64, width: usize) -> Value {
    word.bits[width..].fill(0);
    let open = open & mask(width);
    word.kind = if open == 0 { SCALAR } else { 4 };
    Value {
        word,
        open,
        address: None,
        function: None,
        identity: 0,
        range: None,
    }
}

fn bit(value: Value, index: usize) -> Option<u32> {
    (value.open & (1 << index) == 0).then_some(value.word.bits[index])
}

fn inverted<M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    value: Option<u32>,
) -> Option<u32> {
    value.map(|value| engine.invert(value))
}

fn gate<M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    operation: u32,
    left: Option<u32>,
    right: Option<u32>,
) -> Option<u32> {
    match (left, right) {
        (Some(left), Some(right)) => Some(engine.apply(operation, left, right)),
        (Some(0), _) | (_, Some(0)) if operation == AND => Some(0),
        (Some(1), _) | (_, Some(1)) if operation == OR => Some(1),
        _ => None,
    }
}

fn put(word: &mut Word, open: &mut u64, index: usize, value: Option<u32>) {
    match value {
        Some(value) => word.bits[index] = value,
        None => *open |= 1 << index,
    }
}

pub(super) fn unary<M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    value: Value,
    width: usize,
    operation: Unary,
) -> Option<Value> {
    let value = formed(value.word, value.open, width);
    if value.open == 0 {
        return super::unary(engine, value, width, operation);
    }
    let mut word = Word::literal(0);
    let mut open = 0;
    match operation {
        Unary::ZeroExtend => return Some(value),
        Unary::SignExtend => {
            word = value.word;
            open = value.open;
            for index in width..64 {
                put(&mut word, &mut open, index, bit(value, width - 1));
            }
            return Some(formed(word, open, 64));
        }
        Unary::Negate => {
            return arithmetic(
                engine,
                1,
                Value::literal(0),
                value,
                width,
                Arithmetic::Subtract,
            );
        }
        Unary::Not => {
            for index in 0..width {
                put(
                    &mut word,
                    &mut open,
                    index,
                    inverted(engine, bit(value, index)),
                );
            }
        }
        Unary::Swap => {
            for index in 0..width {
                put(
                    &mut word,
                    &mut open,
                    index,
                    bit(value, (width / 8 - index / 8 - 1) * 8 + index % 8),
                );
            }
        }
        _ => open = mask(width),
    }
    (engine.result.status == 0).then(|| formed(word, open, width))
}

fn bound(value: Value, width: usize, maximum: bool, signed: bool) -> Word {
    let mut word = value.word;
    word.kind = SCALAR;
    for index in 0..width {
        if value.open & (1 << index) != 0 {
            word.bits[index] =
                u32::from(maximum ^ (signed && index + 1 == width));
        }
    }
    word
}

pub(super) fn arithmetic<M: Memory + ?Sized>(
    engine: &mut Engine<'_, M>,
    path: u32,
    left: Value,
    right: Value,
    width: usize,
    operation: Arithmetic,
) -> Option<Value> {
    let left = formed(left.word, left.open, width);
    let right = formed(right.word, right.open, width);
    if left.open | right.open == 0 {
        return super::arithmetic(engine, path, left, right, width, operation);
    }
    let mut word = Word::literal(0);
    let mut open = 0;
    match operation {
        Arithmetic::And | Arithmetic::Or | Arithmetic::Xor => {
            let operation = match operation {
                Arithmetic::And => AND,
                Arithmetic::Or => OR,
                _ => XOR,
            };
            for index in 0..width {
                put(
                    &mut word,
                    &mut open,
                    index,
                    gate(
                        engine,
                        operation,
                        bit(left, index),
                        bit(right, index),
                    ),
                );
            }
        }
        Arithmetic::Add | Arithmetic::Subtract => {
            let subtract = matches!(operation, Arithmetic::Subtract);
            let mut carry = Some(u32::from(subtract));
            for index in 0..width {
                let a = bit(left, index);
                let b = bit(right, index);
                let b = if subtract { inverted(engine, b) } else { b };
                let different = gate(engine, XOR, a, b);
                put(
                    &mut word,
                    &mut open,
                    index,
                    gate(engine, XOR, different, carry),
                );
                let generated = gate(engine, AND, a, b);
                let passed = gate(engine, AND, different, carry);
                carry = gate(engine, OR, generated, passed);
            }
        }
        Arithmetic::ShiftLeft
        | Arithmetic::ShiftRight
        | Arithmetic::ShiftSigned
        | Arithmetic::RotateLeft
        | Arithmetic::RotateRight => {
            let count =
                formed(right.word, right.open, if width == 64 { 6 } else { 5 });
            if let Some(distance) =
                count.scalar().and_then(|count| count.constant(64))
            {
                let distance = distance as usize;
                for index in 0..width {
                    let source = match operation {
                        Arithmetic::ShiftLeft => index.checked_sub(distance),
                        Arithmetic::ShiftRight => (index + distance < width)
                            .then_some(index + distance),
                        Arithmetic::ShiftSigned => {
                            Some((index + distance).min(width - 1))
                        }
                        Arithmetic::RotateLeft => {
                            Some((index + width - distance) % width)
                        }
                        _ => Some((index + distance) % width),
                    };
                    put(
                        &mut word,
                        &mut open,
                        index,
                        source.map_or(Some(0), |index| bit(left, index)),
                    );
                }
            } else {
                open = mask(width);
            }
        }
        Arithmetic::Equal | Arithmetic::Different => {
            let mut different = 0;
            for index in 0..width {
                if let (Some(a), Some(b)) =
                    (bit(left, index), bit(right, index))
                {
                    let delta = engine.apply(XOR, a, b);
                    different = engine.apply(OR, different, delta);
                }
            }
            if engine.apply(AND, path, different) == path {
                word.bits[0] =
                    u32::from(matches!(operation, Arithmetic::Different));
            } else {
                open = 1;
            }
        }
        Arithmetic::Less
        | Arithmetic::LessEqual
        | Arithmetic::LessSigned
        | Arithmetic::LessEqualSigned => {
            let signed = matches!(
                operation,
                Arithmetic::LessSigned | Arithmetic::LessEqualSigned
            );
            let inclusive = matches!(
                operation,
                Arithmetic::LessEqual | Arithmetic::LessEqualSigned
            );
            let lower_left = bound(left, width, false, signed);
            let upper_left = bound(left, width, true, signed);
            let lower_right = bound(right, width, false, signed);
            let upper_right = bound(right, width, true, signed);
            let (yes, no) = if inclusive {
                let greater =
                    engine.less(&lower_right, &upper_left, width, signed);
                let yes = engine.invert(greater);
                let no = engine.less(&upper_right, &lower_left, width, signed);
                (yes, no)
            } else {
                let yes = engine.less(&upper_left, &lower_right, width, signed);
                let less =
                    engine.less(&lower_left, &upper_right, width, signed);
                let no = engine.invert(less);
                (yes, no)
            };
            let settled = engine.apply(OR, yes, no);
            if engine.apply(AND, path, settled) == path {
                word.bits[0] = yes;
            } else {
                open = 1;
            }
        }
        Arithmetic::Divide
        | Arithmetic::DivideSigned
        | Arithmetic::Remainder
        | Arithmetic::RemainderSigned => {
            let divisor = right.scalar()?;
            let zero = engine.equal(&divisor, &Word::literal(0), width);
            if engine.apply(AND, path, zero) != 0 {
                return None;
            }
            if matches!(operation, Arithmetic::DivideSigned) {
                let minus_one =
                    engine.equal(&divisor, &Word::literal(u64::MAX), width);
                if engine.apply(AND, path, minus_one) != 0 {
                    return None;
                }
            }
            open = mask(width);
        }
        Arithmetic::Multiply
            if left.scalar().and_then(|word| word.constant(width))
                == Some(0)
                || right.scalar().and_then(|word| word.constant(width))
                    == Some(0) => {}
        _ => open = mask(width),
    }
    (engine.result.status == 0).then(|| formed(word, open, width))
}
