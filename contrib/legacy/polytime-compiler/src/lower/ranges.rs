extern crate alloc;

use alloc::{vec, vec::Vec};

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{MemoryAddress, MemoryUpperBound},
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};
use ::wasm_direct_core::primitive::{BigPrimitive, Primitive, SignedPrimitive, UnsignedPrimitive};
use crate::consts::{BITS_PER_BYTE, LATTICE_BITS};

const MAX_RANGE_CELLS: usize = 4_194_304;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct ValueRange {
    bits: u8,
    min: u64,
    max: u64,
}

impl ValueRange {
    #[inline]
    fn exact(ty: ::polyasm::ValueType, value: u64) -> Self {
        let bits = value_bits(ty);
        let value = value & value_mask(bits);
        Self {
            bits,
            min: value,
            max: value,
        }
    }

    #[inline]
    fn top(ty: ::polyasm::ValueType) -> Self {
        let bits = value_bits(ty);
        Self {
            bits,
            min: 0,
            max: value_mask(bits),
        }
    }

    #[inline]
    const fn is_exact(self) -> bool {
        self.min == self.max
    }

    fn join(self, incoming: Self, widen: bool) -> Self {
        debug_assert_eq!(self.bits, incoming.bits);
        let mut min = self.min.min(incoming.min);
        let mut max = Ord::max(self.max, incoming.max);
        if widen {
            if min < self.min {
                min = 0;
            }
            if max > self.max {
                max = value_mask(self.bits);
            }
        }
        Self {
            bits: self.bits,
            min,
            max,
        }
    }
}

#[inline]
pub(super) fn exact_register(
    ranges: Option<&[ValueRange]>,
    register: u16,
) -> Option<u64> {
    ranges
        .and_then(|ranges| ranges.get(register.to_usize()))
        .copied()
        .filter(|range| range.is_exact())
        .map(|range| range.min)
}

pub(super) fn analyze_ranges(
    function: &::polyasm::Function,
    starts: &[u32],
    memory_pages: Option<u32>,
) -> Result<Option<Vec<Option<Vec<ValueRange>>>>> {
    let cells = starts.len().saturating_mul(function.registers().len());
    if cells > MAX_RANGE_CELLS {
        return Ok(None);
    }

    let mut initial = function
        .registers()
        .iter()
        .copied()
        .map(|ty| ValueRange::exact(ty, 0))
        .collect::<Vec<_>>();
    for (&ty, range) in function.params().iter().zip(&mut initial) {
        *range = ValueRange::top(ty);
    }
    let mut entries = vec![None; starts.len()];
    entries[0] = Some(initial);
    let mut queued = vec![false; starts.len()];
    queued[0] = true;
    let mut work = vec![0_usize];

    while let Some(block) = work.pop() {
        queued[block] = false;
        let mut output = entries[block]
            .as_ref()
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?
            .clone();
        let start = starts[block].to_usize();
        let end = starts
            .get(block + 1)
            .copied()
            .map_or(function.code().len(), |end| end.to_usize());
        for instruction in &function.code()[start..end] {
            transfer_ranges(function, instruction, &mut output, memory_pages)?;
        }
        for successor in range_successors(function, starts, block, &output)?
            .into_iter()
            .flatten()
        {
            let changed = merge_range_entry(
                &mut entries[successor],
                &output,
                successor <= block,
            );
            if changed && !queued[successor] {
                queued[successor] = true;
                work.push(successor);
            }
        }
    }
    Ok(Some(entries))
}

fn range_successors(
    function: &::polyasm::Function,
    starts: &[u32],
    block: usize,
    ranges: &[ValueRange],
) -> Result<[Option<usize>; 2]> {
    let end = starts
        .get(block + 1)
        .copied()
        .unwrap_or(function.code().len() as u32);
    let instruction = &function.code()[end.to_usize() - 1];
    let target = |pc: i64| {
        u32::try_from(pc)
            .ok()
            .and_then(|pc| starts.binary_search(&pc).ok())
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))
    };
    let fallthrough = || {
        starts
            .get(block + 1)
            .map(|_| block + 1)
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))
    };
    match instruction.opcode {
        ::polyasm::Opcode::Branch => {
            Ok([Some(target(instruction.immediate)?), None])
        }
        ::polyasm::Opcode::BranchIf => {
            let when_true = target(instruction.immediate)?;
            let when_false = fallthrough()?;
            match exact_register(Some(ranges), instruction.src0) {
                Some(0) => Ok([Some(when_false), None]),
                Some(_) => Ok([Some(when_true), None]),
                None => Ok([Some(when_true), Some(when_false)]),
            }
        }
        ::polyasm::Opcode::PortableFallback
        | ::polyasm::Opcode::Return
        | ::polyasm::Opcode::Trap => Ok([None, None]),
        _ if block + 1 < starts.len() => Ok([Some(block + 1), None]),
        _ => Err(Error::new(ErrorKind::InvalidControlFlow)),
    }
}

fn merge_range_entry(
    entry: &mut Option<Vec<ValueRange>>,
    incoming: &[ValueRange],
    widen: bool,
) -> bool {
    let Some(current) = entry else {
        *entry = Some(incoming.to_vec());
        return true;
    };
    let mut changed = false;
    for (current, &incoming) in current.iter_mut().zip(incoming) {
        let joined = current.join(incoming, widen);
        changed |= joined != *current;
        *current = joined;
    }
    changed
}

pub(super) fn transfer_ranges(
    function: &::polyasm::Function,
    instruction: &::polyasm::Instruction,
    ranges: &mut [ValueRange],
    memory_pages: Option<u32>,
) -> Result<()> {
    use polyasm::Opcode as P;

    let read = |register: u16| {
        ranges
            .get(register.to_usize())
            .copied()
            .ok_or(Error::new(ErrorKind::InvalidRegister))
    };
    let result = match instruction.opcode {
        P::Const => Some(ValueRange::exact(
            instruction.ty,
            instruction.immediate.to_u64(),
        )),
        P::Move => Some(read(instruction.src0)?),
        P::Neg | P::Not => {
            Some(unary_range(instruction.opcode, read(instruction.src0)?))
        }
        P::ReinterpretLittle | P::ReinterpretBig => Some(ValueRange {
            bits: value_bits(instruction.ty),
            ..read(instruction.src0)?
        }),
        P::Add
        | P::And
        | P::Div
        | P::Mul
        | P::Or
        | P::Rem
        | P::ShiftLeft
        | P::ShiftRight
        | P::Sub
        | P::Xor => Some(binary_range(
            instruction.opcode,
            instruction.ty,
            read(instruction.src0)?,
            read(instruction.src1)?,
        )),
        P::CompareEq
        | P::CompareGe
        | P::CompareGt
        | P::CompareLe
        | P::CompareLt
        | P::CompareNe => Some(compare_range(
            instruction.opcode,
            instruction.ty,
            *function
                .registers()
                .get(instruction.dst.to_usize())
                .ok_or(Error::new(ErrorKind::InvalidRegister))?,
            read(instruction.src0)?,
            read(instruction.src1)?,
        )),
        P::Select => {
            let condition = read(instruction.src0)?;
            let when_true = read(instruction.src1)?;
            let when_false = read(
                u16::try_from(instruction.immediate)
                    .map_err(|_| Error::new(ErrorKind::InvalidRegister))?,
            )?;
            Some(if condition.is_exact() {
                if condition.min == 0 {
                    when_false
                } else {
                    when_true
                }
            } else {
                when_true.join(when_false, false)
            })
        }
        P::LoadLittle
        | P::LoadBig
        | P::AtomicAddLittle
        | P::AtomicAddBig
        | P::AtomicAndLittle
        | P::AtomicAndBig
        | P::AtomicExchangeLittle
        | P::AtomicExchangeBig
        | P::AtomicLoadLittle
        | P::AtomicLoadBig
        | P::AtomicOrLittle
        | P::AtomicOrBig
        | P::AtomicXorLittle
        | P::AtomicXorBig
        | P::Call
        | P::Syscall => {
            (instruction.dst != ::polyasm::UNUSED_REGISTER).then(|| {
                ValueRange::top(function.registers()[instruction.dst.to_usize()])
            })
        }
        P::MemorySize => Some(memory_pages.map_or_else(
            || ValueRange::top(instruction.ty),
            |pages| ValueRange::exact(instruction.ty, u64::from(pages)),
        )),
        P::MemoryGrow => Some(ValueRange::top(instruction.ty)),
        P::Nop
        | P::StoreLittle
        | P::StoreBig
        | P::AtomicStoreLittle
        | P::AtomicStoreBig
        | P::Branch
        | P::BranchIf
        | P::PortableFallback
        | P::Return
        | P::Trap => None,
        // A range is a scalar fact, so a vector opcode has none to state.
        // Answering "unknown" is the sound direction: it withholds an
        // optimization rather than authorizing a wrong one.
        _ => None,
    };
    if let Some(result) = result {
        let output = ranges
            .get_mut(instruction.dst.to_usize())
            .ok_or(Error::new(ErrorKind::InvalidRegister))?;
        *output = result;
    }
    Ok(())
}

fn unary_range(opcode: ::polyasm::Opcode, input: ValueRange) -> ValueRange {
    let mask = value_mask(input.bits);
    if input.is_exact() {
        let value = match opcode {
            ::polyasm::Opcode::Neg => 0_u64.wrapping_sub(input.min) & mask,
            ::polyasm::Opcode::Not => !input.min & mask,
            _ => return input,
        };
        return ValueRange {
            min: value,
            max: value,
            ..input
        };
    }
    match opcode {
        ::polyasm::Opcode::Not => ValueRange {
            min: mask ^ input.max,
            max: mask ^ input.min,
            ..input
        },
        ::polyasm::Opcode::Neg if input.min != 0 => {
            let modulus = 1_u128 << input.bits;
            ValueRange {
                min: wrapped(modulus - u128::from(input.max), mask),
                max: wrapped(modulus - u128::from(input.min), mask),
                ..input
            }
        }
        ::polyasm::Opcode::Neg => ValueRange {
            min: 0,
            max: mask,
            ..input
        },
        _ => input,
    }
}

fn binary_range(
    opcode: ::polyasm::Opcode,
    ty: ::polyasm::ValueType,
    lhs: ValueRange,
    rhs: ValueRange,
) -> ValueRange {
    let top = ValueRange::top(ty);
    if ty.is_float() {
        return top;
    }
    if lhs.is_exact() && rhs.is_exact() {
        return exact_binary(opcode, ty, lhs.min, rhs.min)
            .map_or(top, |value| ValueRange::exact(ty, value));
    }
    let mask = u128::from(value_mask(lhs.bits));
    let bounded = |min: u128, max: u128| {
        if max > mask {
            return None;
        }
        let min = min.try_to_usize().map(u64::from_usize)?;
        let max = max.try_to_usize().map(u64::from_usize)?;
        Some(ValueRange {
            bits: lhs.bits,
            min,
            max,
        })
    };
    match opcode {
        ::polyasm::Opcode::Add => bounded(
            u128::from(lhs.min) + u128::from(rhs.min),
            u128::from(lhs.max) + u128::from(rhs.max),
        ),
        ::polyasm::Opcode::Sub if lhs.min >= rhs.max => bounded(
            u128::from(lhs.min - rhs.max),
            u128::from(lhs.max - rhs.min),
        ),
        ::polyasm::Opcode::Mul => bounded(
            u128::from(lhs.min) * u128::from(rhs.min),
            u128::from(lhs.max) * u128::from(rhs.max),
        ),
        ::polyasm::Opcode::And => Some(ValueRange {
            bits: lhs.bits,
            min: 0,
            max: lhs.max.min(rhs.max),
        }),
        ::polyasm::Opcode::Or | ::polyasm::Opcode::Xor => Some(ValueRange {
            bits: lhs.bits,
            min: 0,
            max: covering_mask(lhs.max) | covering_mask(rhs.max),
        }),
        ::polyasm::Opcode::Div if !ty.is_signed() && rhs.min != 0 => bounded(
            u128::from(lhs.min / rhs.max),
            u128::from(lhs.max / rhs.min),
        ),
        ::polyasm::Opcode::Rem if !ty.is_signed() && rhs.min != 0 => {
            bounded(0, u128::from(lhs.max.min(rhs.max - 1)))
        }
        ::polyasm::Opcode::ShiftLeft if rhs.is_exact() => {
            let shift = shift_amount(rhs.min, lhs.bits);
            bounded(u128::from(lhs.min) << shift, u128::from(lhs.max) << shift)
        }
        ::polyasm::Opcode::ShiftRight if rhs.is_exact() && !ty.is_signed() => {
            let shift = shift_amount(rhs.min, lhs.bits);
            bounded(u128::from(lhs.min >> shift), u128::from(lhs.max >> shift))
        }
        _ => None,
    }
    .unwrap_or(top)
}

fn compare_range(
    opcode: ::polyasm::Opcode,
    operand_ty: ::polyasm::ValueType,
    result_ty: ::polyasm::ValueType,
    lhs: ValueRange,
    rhs: ValueRange,
) -> ValueRange {
    if !lhs.is_exact() || !rhs.is_exact() || operand_ty.is_float() {
        return ValueRange {
            bits: value_bits(result_ty),
            min: 0,
            max: 1,
        };
    }
    let bits = value_bits(operand_ty);
    let value = match opcode {
        ::polyasm::Opcode::CompareEq => lhs.min == rhs.min,
        ::polyasm::Opcode::CompareNe => lhs.min != rhs.min,
        ::polyasm::Opcode::CompareGe if operand_ty.is_signed() => {
            signed_value(lhs.min, bits) >= signed_value(rhs.min, bits)
        }
        ::polyasm::Opcode::CompareGt if operand_ty.is_signed() => {
            signed_value(lhs.min, bits) > signed_value(rhs.min, bits)
        }
        ::polyasm::Opcode::CompareLe if operand_ty.is_signed() => {
            signed_value(lhs.min, bits) <= signed_value(rhs.min, bits)
        }
        ::polyasm::Opcode::CompareLt if operand_ty.is_signed() => {
            signed_value(lhs.min, bits) < signed_value(rhs.min, bits)
        }
        ::polyasm::Opcode::CompareGe => lhs.min >= rhs.min,
        ::polyasm::Opcode::CompareGt => lhs.min > rhs.min,
        ::polyasm::Opcode::CompareLe => lhs.min <= rhs.min,
        ::polyasm::Opcode::CompareLt => lhs.min < rhs.min,
        _ => return ValueRange::top(result_ty),
    };
    ValueRange::exact(result_ty, u64::from(value))
}

fn exact_binary(
    opcode: ::polyasm::Opcode,
    ty: ::polyasm::ValueType,
    lhs: u64,
    rhs: u64,
) -> Option<u64> {
    let bits = value_bits(ty);
    let mask = value_mask(bits);
    let shift = shift_amount(rhs, bits);
    let value = match opcode {
        ::polyasm::Opcode::Add => lhs.wrapping_add(rhs),
        ::polyasm::Opcode::And => lhs & rhs,
        ::polyasm::Opcode::Mul => lhs.wrapping_mul(rhs),
        ::polyasm::Opcode::Or => lhs | rhs,
        ::polyasm::Opcode::ShiftLeft => lhs.wrapping_shl(shift),
        ::polyasm::Opcode::Sub => lhs.wrapping_sub(rhs),
        ::polyasm::Opcode::Xor => lhs ^ rhs,
        ::polyasm::Opcode::ShiftRight if ty.is_signed() => {
            let shifted = signed_value(lhs, bits).wrapping_shr(shift);
            u64::from_usize(shifted.try_to_isize()?.to_unsigned())
        }
        ::polyasm::Opcode::ShiftRight => lhs.wrapping_shr(shift),
        ::polyasm::Opcode::Div | ::polyasm::Opcode::Rem if rhs == 0 => {
            return None;
        }
        ::polyasm::Opcode::Div if ty.is_signed() => {
            let lhs = signed_value(lhs, bits);
            let rhs = signed_value(rhs, bits);
            let minimum = -(1_i128 << (bits - 1));
            if lhs == minimum && rhs == -1 {
                return None;
            }
            u64::from_usize((lhs / rhs).try_to_isize()?.to_unsigned())
        }
        ::polyasm::Opcode::Rem if ty.is_signed() => {
            let lhs = signed_value(lhs, bits);
            let rhs = signed_value(rhs, bits);
            let minimum = -(1_i128 << (bits - 1));
            if lhs == minimum && rhs == -1 {
                0
            } else {
                u64::from_usize((lhs % rhs).try_to_isize()?.to_unsigned())
            }
        }
        ::polyasm::Opcode::Div => lhs / rhs,
        ::polyasm::Opcode::Rem => lhs % rhs,
        _ => return None,
    };
    Some(value & mask)
}

/// The low bits of a wide intermediate, as this lattice stores them.
///
/// The lattice computes in [`u128`] so a sum or a product cannot wrap before
/// it is bounded, then keeps the bits the value's own width admits. Masking
/// first is what makes the narrowing exact rather than a truncation nobody
/// declared.
#[inline]
fn wrapped(value: u128, mask: u64) -> u64 {
    // SAFETY: masking by a `u64` leaves a value below `2^64`, which is a
    // `u64` exactly.
    unsafe {
        u64::from_usize_unchecked(
            (value & u128::from(mask)).to_usize_unchecked(),
        )
    }
}

/// The shift a value of `bits` width takes, masked to that width.
///
/// A shift wider than the value is not a wider shift, it is the shift modulo
/// the width, which is what both PolyASM and every target agree on.
#[inline]
fn shift_amount(value: u64, bits: u8) -> u32 {
    let masked = value & u64::from(bits.saturating_sub(1));
    // SAFETY: the mask is below the value width, which `value_bits` caps at
    // `LATTICE_BITS`, so the amount is at most sixty-three.
    unsafe { u32::from_usize_unchecked(masked.to_usize()) }
}

/// The width in bits this lattice tracks a value of `ty` at.
///
/// `ValueType::bytes` reaches sixty-four for `V512`, so the product with
/// [`BITS_PER_BYTE`] reaches five hundred and twelve and does not fit the `u8`
/// this lattice counts bits in -- the previous spelling wrapped it to zero,
/// which made [`ValueRange::top`] answer *exactly zero* for every vector type
/// instead of answering "unknown", and a lattice whose top is a constant
/// proves things that are not true. A range here is a pair of [`u64`] bounds
/// and cannot describe anything wider, so a wider type is tracked at the
/// widest width those bounds have, where the range spans everything and
/// proves nothing.
#[inline]
fn value_bits(ty: ::polyasm::ValueType) -> u8 {
    match u8::try_from_usize(ty.bytes().saturating_mul(BITS_PER_BYTE)) {
        Some(bits) if bits <= LATTICE_BITS => bits,
        _ => LATTICE_BITS,
    }
}

#[inline]
fn signed_value(value: u64, bits: u8) -> i128 {
    if bits == 32 {
        // SAFETY: masking to the low `u32::BITS` bits leaves a value below
        // `2^32`, which is a `u32` exactly.
        let narrow = unsafe {
            u32::from_usize_unchecked((value & u64::from(u32::MAX)).to_usize())
        };
        i128::from(narrow.to_signed())
    } else {
        i128::from(value.to_i64())
    }
}

#[inline]
const fn value_mask(bits: u8) -> u64 {
    if bits == 64 {
        u64::MAX
    } else {
        (1_u64 << bits) - 1
    }
}

#[inline]
const fn covering_mask(value: u64) -> u64 {
    if value == 0 {
        0
    } else {
        u64::MAX >> value.leading_zeros()
    }
}

pub(super) fn memory_address(
    instruction: &::polyasm::Instruction,
    ranges: Option<&[ValueRange]>,
    memory_bytes: Option<u64>,
) -> Result<MemoryAddress> {
    let fallback = || {
        Ok(MemoryAddress::Register {
            base: instruction.src0,
            offset: i32::try_from(instruction.immediate)
                .map_err(|_| Error::new(ErrorKind::InvalidMemory))?,
            upper_bound: None,
        })
    };
    let (Some(ranges), Some(memory_bytes)) = (ranges, memory_bytes) else {
        return fallback();
    };
    let Some(base) = ranges.get(instruction.src0.to_usize()).copied() else {
        return Err(Error::new(ErrorKind::InvalidRegister));
    };
    let Some((min, max)) = effective_range(base, instruction.immediate) else {
        return fallback();
    };
    let width = instruction.ty.bytes().to_u64();
    let atomic = instruction.opcode.is_atomic();
    let bounded = max
        .checked_add(width)
        .is_some_and(|end| end <= memory_bytes);
    let aligned = !atomic || min == max && min.is_multiple_of(width);
    if !bounded || !aligned {
        return fallback();
    }
    if min == max {
        return u32::try_from(min)
            .map(MemoryAddress::Fixed)
            .map_err(|_| Error::new(ErrorKind::InvalidMemory));
    }
    let offset = i32::try_from(instruction.immediate)
        .ok()
        .filter(|&offset| offset >= 0);
    let upper_bound = u32::try_from(max).ok();
    match (offset, upper_bound) {
        (Some(offset), Some(upper_bound)) => Ok(MemoryAddress::Register {
            base: instruction.src0,
            offset,
            upper_bound: Some(MemoryUpperBound::new(upper_bound)),
        }),
        _ => fallback(),
    }
}

fn effective_range(range: ValueRange, offset: i64) -> Option<(u64, u64)> {
    if offset >= 0 {
        let offset = offset.to_u64();
        Some((
            range.min.checked_add(offset)?,
            range.max.checked_add(offset)?,
        ))
    } else {
        let offset = offset.unsigned_abs();
        Some((
            range.min.checked_sub(offset)?,
            range.max.checked_sub(offset)?,
        ))
    }
}
