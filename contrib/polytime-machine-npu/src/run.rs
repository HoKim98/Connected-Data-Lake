//! A run of the stages of a record over linear memory and the globals: each
//! base instruction runs on the PE core, each device operation and the engine
//! of each extension function run the result their engines compute, and a call
//! enters the stages of its record up to its return.

use ::alloc::{collections::BTreeMap, vec::Vec};

use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Binary, Compare, Convert, Instruction, Program, Register, Type,
        Unary, Value,
    },
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, SplitPrimitive},
};

use crate::{Lowered, consts::DEPTH, extension::Engine};

/// The run of a record on the card where its stage text holds commands, over
/// the bits of its arguments and linear memory, which answers the bits of
/// each result the card wrote where the record ran there.
type Stage<'a> =
    dyn FnMut(u32, &[u64], &mut [u8]) -> Result<Option<Vec<u64>>> + 'a;

/// One run over the stages of the machine: `stage` runs a record on the card
/// where its stage text holds commands and answers the bits of its results
/// where it ran there.
pub(crate) struct Run<'a> {
    pub(crate) laid: &'a BTreeMap<u32, Lowered>,
    pub(crate) program: &'a Program,
    pub(crate) memory: &'a mut [u8],
    pub(crate) globals: &'a mut [Value],
    pub(crate) depth: u32,
    pub(crate) stage: &'a mut Stage<'a>,
}

impl Run<'_> {
    /// Runs the record of the ordinal `record` with the bits of `arguments`
    /// in its parameters, and answers the bits each result holds.
    pub(crate) fn record(
        &mut self,
        record: u32,
        arguments: &[u64],
    ) -> Result<Vec<u64>> {
        let laid = self.laid;
        let program = self.program;
        self.depth += 1;
        if self.depth > DEPTH {
            bail!(Interrupted, "the run nests past {DEPTH} calls")
        }
        let outside =
            || bail!(Interrupted, "record {record} runs off the card");
        let Some(lowered) = laid.get(&record) else {
            return outside();
        };
        let Some(source) = program.records.get(record.to_usize()) else {
            return outside();
        };
        if let Some(answers) = (self.stage)(record, arguments, self.memory)? {
            self.depth -= 1;
            return Ok(answers);
        }
        if let Some(Engine {
            function,
            parameters,
        }) = &lowered.engine
        {
            let words: Vec<_> = (parameters.iter().zip(arguments))
                .map(|(each, &bits)| (each.ty, self::mask(each.ty, bits)))
                .collect();
            let answer = function.run(self.memory, &words);
            self.depth -= 1;
            return answer.map(|answer| answer.into_iter().collect());
        }
        let mut labels = BTreeMap::new();
        for (at, instruction) in lowered.body.iter().enumerate() {
            if let Instruction::Label(label) = *instruction {
                labels.insert(label.0, at);
            }
        }
        let mut regs = BTreeMap::new();
        for (&parameter, &argument) in source.parameters.iter().zip(arguments) {
            regs.insert(parameter.index, self::mask(parameter.ty, argument));
        }
        let mut at = 0;
        let answer = loop {
            let Some(instruction) = lowered.body.get(at) else {
                bail!(InvalidData, "record {record} runs past its stages")
            };
            at += 1;
            let get = |register: &Register| self::get(&regs, *register);
            match *instruction {
                Instruction::Label(_) => {}
                Instruction::Jump(to) => at = self::landing(&labels, to.0)?,
                Instruction::Branch { condition, to } => {
                    if get(&condition) != 0 {
                        at = self::landing(&labels, to.0)?;
                    }
                }
                Instruction::Switch {
                    index,
                    ref targets,
                    default,
                } => {
                    let index = get(&index).to_usize();
                    let label = targets.get(index).copied().unwrap_or(default);
                    at = self::landing(&labels, label.0)?;
                }
                Instruction::Call {
                    record,
                    ref arguments,
                    ref results,
                } => {
                    let arguments: Vec<u64> =
                        arguments.iter().map(&get).collect();
                    let answers = self.record(record, &arguments)?;
                    for (&result, bits) in results.iter().zip(answers) {
                        self::put(&mut regs, result, bits);
                    }
                }
                Instruction::Return(ref values) => {
                    break values.iter().map(&get).collect();
                }
                Instruction::Trap => {
                    bail!(Interrupted, "record {record} traps")
                }
                Instruction::Const { to, value } => {
                    self::put(&mut regs, to, self::bits(value));
                }
                Instruction::Move { to, from } => {
                    let value = get(&from);
                    self::put(&mut regs, to, value);
                }
                Instruction::Select {
                    to,
                    condition,
                    then,
                    otherwise,
                } => {
                    let pick = if get(&condition) != 0 {
                        then
                    } else {
                        otherwise
                    };
                    let value = get(&pick);
                    self::put(&mut regs, to, value);
                }
                Instruction::Unary { op, to, from } => {
                    let value = self::unary(op, from.ty, get(&from))?;
                    self::put(&mut regs, to, value);
                }
                Instruction::Binary { op, to, a, b } => {
                    let value = self::binary(op, a.ty, get(&a), get(&b))?;
                    self::put(&mut regs, to, value);
                }
                Instruction::Compare { op, to, a, b } => {
                    let value = self::compare(op, a.ty, get(&a), get(&b));
                    self::put(&mut regs, to, value);
                }
                Instruction::Convert { op, to, from } => {
                    let value = self::convert(op, from.ty, to.ty, get(&from))?;
                    self::put(&mut regs, to, value);
                }
                Instruction::Load { to, access, signed } => {
                    let count = u64::from(access.bytes.count());
                    let raw = self.load(get(&access.address), &access)?;
                    let width = 8 * count;
                    let value = if signed && width < 64 {
                        let shift = 64 - width;
                        (((raw << shift).cast_signed()) >> shift)
                            .cast_unsigned()
                    } else {
                        raw
                    };
                    self::put(&mut regs, to, self::mask(to.ty, value));
                }
                Instruction::Store { from, access } => {
                    self.store(get(&access.address), &access, get(&from))?;
                }
                Instruction::GlobalGet { to, global } => {
                    let bits = self::bits(self.global(global)?);
                    self::put(&mut regs, to, bits);
                }
                Instruction::GlobalSet { global, from } => {
                    let ty = self.global(global)?.ty();
                    let at = global.to_usize();
                    self.globals[at] = self::value(ty, get(&from));
                }
                Instruction::MemorySize { to } => {
                    let pages = self.memory.len() as u64 / PAGE;
                    self::put(&mut regs, to, pages);
                }
                // linear memory of the card keeps its size
                Instruction::MemoryGrow { to, .. } => {
                    self::put(&mut regs, to, u64::MAX);
                }
                Instruction::MemoryCopy { to, from, length } => {
                    self.copy(get(&to), get(&from), get(&length))?;
                }
                Instruction::MemoryFill { to, value, length } => {
                    self.fill(get(&to), get(&value), get(&length))?;
                }
                _ => {
                    bail!(Unsupported, "{instruction:?} lies outside this run")
                }
            }
        };
        self.depth -= 1;
        Ok(answer)
    }

    /// Answers the global of the ordinal `global`.
    fn global(&self, global: u32) -> Result<Value> {
        match self.globals.get(global.to_usize()) {
            Some(&value) => Ok(value),
            None => bail!(InvalidData, "global {global} lies past the end"),
        }
    }

    /// Answers the bytes of linear memory at `address`, little endian.
    fn load(&self, address: u64, access: &Access) -> Result<u64> {
        let count = usize::from(access.bytes.count());
        let bytes = self.region(address, access.offset, count)?;
        let mut value = [0; 8];
        value[..count].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(value))
    }

    /// Writes the low bytes of `bits` into linear memory at `address`.
    fn store(
        &mut self,
        address: u64,
        access: &Access,
        bits: u64,
    ) -> Result<()> {
        let count = usize::from(access.bytes.count());
        let at = self.span(address, access.offset, count)?;
        self.memory[at..at + count]
            .copy_from_slice(&bits.to_le_bytes()[..count]);
        Ok(())
    }

    /// Copies `length` bytes of linear memory, the ranges free to overlap.
    fn copy(&mut self, to: u64, from: u64, length: u64) -> Result<()> {
        let length = length.to_usize();
        let (to, from) =
            (self.span(to, 0, length)?, self.span(from, 0, length)?);
        self.memory.copy_within(from..from + length, to);
        Ok(())
    }

    /// Writes the low byte of `value` over `length` bytes of linear memory.
    fn fill(&mut self, to: u64, value: u64, length: u64) -> Result<()> {
        let length = length.to_usize();
        let at = self.span(to, 0, length)?;
        self.memory[at..at + length].fill(value.to_le_bytes()[0]);
        Ok(())
    }

    /// Answers the bytes of `count` at `address` plus `offset`.
    fn region(&self, address: u64, offset: u64, count: usize) -> Result<&[u8]> {
        let at = self.span(address, offset, count)?;
        Ok(&self.memory[at..at + count])
    }

    /// Answers the start of a span of `count` bytes inside linear memory.
    fn span(&self, address: u64, offset: u64, count: usize) -> Result<usize> {
        let start = address
            .checked_add(offset)
            .and_then(|at| usize::try_from(at).ok());
        let room = self.memory.len();
        match start.filter(|&at| at <= room && count <= room - at) {
            Some(at) => Ok(at),
            None => bail!(Interrupted, "an access reaches past linear memory"),
        }
    }
}

/// Answers the bits of `value`.
pub(crate) fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the value of `ty` the low bits of `bits` hold.
pub(crate) fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(bits.low_half()),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(bits.low_half()),
        Type::F64 => Value::F64(bits),
    }
}

/// Answers the bits `register` holds, zero where the run wrote none.
fn get(regs: &BTreeMap<u32, u64>, register: Register) -> u64 {
    regs.get(&register.index).copied().unwrap_or(0)
}

/// Writes the bits of `register`, narrow registers keeping their low half.
fn put(regs: &mut BTreeMap<u32, u64>, register: Register, bits: u64) {
    regs.insert(register.index, self::mask(register.ty, bits));
}

/// Answers the bits `ty` holds, a narrow type keeping its low half.
fn mask(ty: Type, bits: u64) -> u64 {
    match ty {
        Type::I32 | Type::F32 => u64::from(bits.low_half()),
        Type::I64 | Type::F64 => bits,
    }
}

/// Answers the arm of the label `label`.
fn landing(labels: &BTreeMap<u32, usize>, label: u32) -> Result<usize> {
    match labels.get(&label) {
        Some(&at) => Ok(at),
        None => bail!(
            InvalidData,
            "a transfer names label {label}, which the record lacks"
        ),
    }
}

/// Answers the bits of `op` over one value.
fn unary(op: Unary, ty: Type, x: u64) -> Result<u64> {
    let integer = |width: u32| -> Result<u64> {
        let value = x & (u64::MAX >> (64 - width));
        Ok(match op {
            Unary::Clz => u64::from(value.leading_zeros() - (64 - width)),
            Unary::Ctz => u64::from((value | (1 << width)).trailing_zeros()),
            Unary::Popcnt => u64::from(value.count_ones()),
            Unary::Eqz => u64::from(value == 0),
            Unary::Extend8S => self::sign(value, 8, width),
            Unary::Extend16S => self::sign(value, 16, width),
            Unary::Extend32S if width == 64 => self::sign(value, 32, width),
            _ => {
                bail!(Unsupported, "{op:?} of {ty:?} lies outside this machine")
            }
        })
    };
    match ty {
        Type::I32 => integer(32),
        Type::I64 => integer(64),
        Type::F32 => {
            let x = f32::from_bits(x.low_half());
            Ok(u64::from(self::unary_f32(op, x)?.to_bits()))
        }
        Type::F64 => Ok(self::unary_f64(op, f64::from_bits(x))?.to_bits()),
    }
}

/// Answers the sign extension of the low `from` bits of `value` within
/// `width` bits.
fn sign(value: u64, from: u32, width: u32) -> u64 {
    let shift = 64 - from;
    let extended = ((value << shift).cast_signed() >> shift).cast_unsigned();
    extended & (u64::MAX >> (64 - width))
}

/// Answers the 32-bit float of `op` over one value.
fn unary_f32(op: Unary, x: f32) -> Result<f32> {
    Ok(match op {
        Unary::Abs => ::libm::fabsf(x),
        Unary::Neg => -x,
        Unary::Sqrt => ::libm::sqrtf(x),
        Unary::Ceil => ::libm::ceilf(x),
        Unary::Floor => ::libm::floorf(x),
        Unary::Trunc => ::libm::truncf(x),
        Unary::Nearest => ::libm::rintf(x),
        _ => bail!(Unsupported, "{op:?} of a float lies outside this machine"),
    })
}

/// Answers the 64-bit float of `op` over one value.
fn unary_f64(op: Unary, x: f64) -> Result<f64> {
    Ok(match op {
        Unary::Abs => ::libm::fabs(x),
        Unary::Neg => -x,
        Unary::Sqrt => ::libm::sqrt(x),
        Unary::Ceil => ::libm::ceil(x),
        Unary::Floor => ::libm::floor(x),
        Unary::Trunc => ::libm::trunc(x),
        Unary::Nearest => ::libm::rint(x),
        _ => bail!(Unsupported, "{op:?} of a float lies outside this machine"),
    })
}

/// Answers the bits of `op` over two values.
fn binary(op: Binary, ty: Type, x: u64, y: u64) -> Result<u64> {
    match ty {
        Type::I32 => Ok(u64::from(self::binary_int(op, 32, x, y)?.low_half())),
        Type::I64 => self::binary_int(op, 64, x, y),
        Type::F32 => {
            let (x, y) =
                (f32::from_bits(x.low_half()), f32::from_bits(y.low_half()));
            Ok(u64::from(self::binary_f32(op, ty, x, y)?.to_bits()))
        }
        Type::F64 => {
            let (x, y) = (f64::from_bits(x), f64::from_bits(y));
            Ok(self::binary_f64(op, ty, x, y)?.to_bits())
        }
    }
}

/// Answers the bits of an integer `op` of `width` bits over two values.
fn binary_int(op: Binary, width: u32, x: u64, y: u64) -> Result<u64> {
    let span = u64::MAX >> (64 - width);
    let (x, y) = (x & span, y & span);
    let count = (y & u64::from(width - 1)) as u32;
    let rest = (width - count) & (width - 1);
    let least = 1_u64 << (width - 1);
    // the signed value of a `width`-bit operand as a 64-bit two's complement
    let signed =
        |value: u64| (value << (64 - width)).cast_signed() >> (64 - width);
    let value = match op {
        Binary::Add => x.wrapping_add(y),
        Binary::Sub => x.wrapping_sub(y),
        Binary::Mul => x.wrapping_mul(y),
        Binary::And => x & y,
        Binary::Or => x | y,
        Binary::Xor => x ^ y,
        Binary::Shl => x << count,
        Binary::ShrU => x >> count,
        Binary::ShrS => (signed(x) >> count).cast_unsigned(),
        Binary::Rotl => (x << count) | (x >> rest),
        Binary::Rotr => (x >> count) | (x << rest),
        Binary::DivU | Binary::RemU | Binary::DivS | Binary::RemS => {
            if y == 0 {
                bail!(Interrupted, "an integer division by zero stops the run")
            }
            match op {
                Binary::DivU => x / y,
                Binary::RemU => x % y,
                Binary::DivS if x == least && y == span => {
                    bail!(
                        Interrupted,
                        "a signed division overflows and stops the run"
                    )
                }
                Binary::DivS => (signed(x) / signed(y)).cast_unsigned(),
                _ if y == span => 0,
                _ => (signed(x) % signed(y)).cast_unsigned(),
            }
        }
        _ => bail!(
            Unsupported,
            "{op:?} of an integer lies outside this machine"
        ),
    };
    Ok(value & span)
}

/// Answers the 32-bit float of `op` over two values.
fn binary_f32(op: Binary, ty: Type, x: f32, y: f32) -> Result<f32> {
    Ok(match op {
        Binary::Add => x + y,
        Binary::Sub => x - y,
        Binary::Mul => x * y,
        Binary::Div => x / y,
        Binary::Min => self::min_f32(x, y),
        Binary::Max => self::max_f32(x, y),
        Binary::Copysign => ::libm::copysignf(x, y),
        _ => bail!(Unsupported, "{op:?} of {ty:?} lies outside this machine"),
    })
}

/// Answers the 64-bit float of `op` over two values.
fn binary_f64(op: Binary, ty: Type, x: f64, y: f64) -> Result<f64> {
    Ok(match op {
        Binary::Add => x + y,
        Binary::Sub => x - y,
        Binary::Mul => x * y,
        Binary::Div => x / y,
        Binary::Min => self::min_f64(x, y),
        Binary::Max => self::max_f64(x, y),
        Binary::Copysign => ::libm::copysign(x, y),
        _ => bail!(Unsupported, "{op:?} of {ty:?} lies outside this machine"),
    })
}

/// Answers the lesser of two 32-bit floats, a NaN propagating and a negative
/// zero winning over a positive zero.
fn min_f32(x: f32, y: f32) -> f32 {
    if x.is_nan() || y.is_nan() {
        f32::NAN
    } else if x < y || (x == y && x.is_sign_negative()) {
        x
    } else {
        y
    }
}

/// Answers the greater of two 32-bit floats.
fn max_f32(x: f32, y: f32) -> f32 {
    if x.is_nan() || y.is_nan() {
        f32::NAN
    } else if x > y || (x == y && !x.is_sign_negative()) {
        x
    } else {
        y
    }
}

/// Answers the lesser of two 64-bit floats.
fn min_f64(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        f64::NAN
    } else if x < y || (x == y && x.is_sign_negative()) {
        x
    } else {
        y
    }
}

/// Answers the greater of two 64-bit floats.
fn max_f64(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        f64::NAN
    } else if x > y || (x == y && !x.is_sign_negative()) {
        x
    } else {
        y
    }
}

/// Answers the 32-bit `0` or `1` of a comparison.
fn compare(op: Compare, ty: Type, x: u64, y: u64) -> u64 {
    let result = match ty {
        Type::I32 => self::compare_int(op, 32, x, y),
        Type::I64 => self::compare_int(op, 64, x, y),
        Type::F32 => self::compare_float(
            op,
            f32::from_bits(x.low_half()),
            f32::from_bits(y.low_half()),
        ),
        Type::F64 => {
            self::compare_float(op, f64::from_bits(x), f64::from_bits(y))
        }
    };
    u64::from(result)
}

/// Answers the comparison of two integers of `width` bits.
fn compare_int(op: Compare, width: u32, x: u64, y: u64) -> bool {
    let span = u64::MAX >> (64 - width);
    let (x, y) = (x & span, y & span);
    let (sx, sy) = (
        (x << (64 - width)).cast_signed(),
        (y << (64 - width)).cast_signed(),
    );
    match op {
        Compare::Eq => x == y,
        Compare::Ne => x != y,
        Compare::LtU => x < y,
        Compare::GtU => x > y,
        Compare::LeU => x <= y,
        Compare::GeU => x >= y,
        Compare::LtS => sx < sy,
        Compare::GtS => sx > sy,
        Compare::LeS => sx <= sy,
        Compare::GeS => sx >= sy,
        _ => false,
    }
}

/// Answers the comparison of two floats.
fn compare_float<F: PartialOrd>(op: Compare, x: F, y: F) -> bool {
    match op {
        Compare::Eq => x == y,
        Compare::Ne => x != y,
        Compare::Lt => x < y,
        Compare::Gt => x > y,
        Compare::Le => x <= y,
        Compare::Ge => x >= y,
        _ => false,
    }
}

/// Answers the bits of a conversion of a value of `from` to `to`.
fn convert(op: Convert, from: Type, to: Type, x: u64) -> Result<u64> {
    Ok(match op {
        Convert::Wrap => u64::from(x.low_half()),
        Convert::ExtendS => (x.low_half().cast_signed() as i64).cast_unsigned(),
        Convert::ExtendU => u64::from(x.low_half()),
        Convert::Reinterpret => self::mask(to, x),
        Convert::Demote => u64::from((f64::from_bits(x) as f32).to_bits()),
        Convert::Promote => (f64::from(f32::from_bits(x.low_half()))).to_bits(),
        Convert::FloatS | Convert::FloatU => {
            let value = match (from, op) {
                (Type::I32, Convert::FloatS) => {
                    f64::from(x.low_half().cast_signed())
                }
                (Type::I32, _) => f64::from(x.low_half()),
                (_, Convert::FloatS) => x.cast_signed() as f64,
                _ => x as f64,
            };
            match to {
                Type::F32 => u64::from((value as f32).to_bits()),
                _ => value.to_bits(),
            }
        }
        _ => {
            let x = match from {
                Type::F32 => f64::from(f32::from_bits(x.low_half())),
                _ => f64::from_bits(x),
            };
            self::truncate(op, to, x)?
        }
    })
}

/// Answers the bits of a truncation of the float `x` to the integer `to`.
fn truncate(op: Convert, to: Type, x: f64) -> Result<u64> {
    let saturating = matches!(op, Convert::TruncSatS | Convert::TruncSatU);
    let signed = matches!(op, Convert::TruncS | Convert::TruncSatS);
    if saturating {
        return Ok(match (to, signed) {
            (Type::I32, true) => u64::from((x as i32).cast_unsigned()),
            (Type::I32, false) => u64::from(x as u32),
            (_, true) => (x as i64).cast_unsigned(),
            (_, false) => x as u64,
        });
    }
    let trimmed = ::libm::trunc(x);
    let (low, high) = match (to, signed) {
        (Type::I32, true) => (-2_147_483_648.0, 2_147_483_648.0),
        (Type::I32, false) => (0.0, 4_294_967_296.0),
        (_, true) => {
            (-9_223_372_036_854_775_808.0, 9_223_372_036_854_775_808.0)
        }
        (_, false) => (0.0, 18_446_744_073_709_551_616.0),
    };
    let signed_low = matches!(to, Type::I32 | Type::I64) && signed;
    let inside = !x.is_nan()
        && trimmed < high
        && (trimmed > low
            || (signed_low && trimmed == low)
            || (!signed && trimmed == 0.0));
    if !inside {
        bail!(Interrupted, "a truncation reaches past its integer")
    }
    Ok(match (to, signed) {
        (Type::I32, true) => u64::from((trimmed as i32).cast_unsigned()),
        (Type::I32, false) => u64::from(trimmed as u32),
        (_, true) => (trimmed as i64).cast_unsigned(),
        (_, false) => trimmed as u64,
    })
}
