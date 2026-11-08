//! The engines of the host machine, which serve the instructions the native
//! code hands to the machine: the complex instructions, the globals, the
//! growth of linear memory and the imports.
//!
//! Each engine follows the default body of its instruction element by
//! element and in the same order of operations, so its answers match the
//! base instructions of that body bit for bit; `Gemm` sums the depth of each
//! element in order while the columns of a row run side by side, and `Exp`
//! answers the `libm` exponential. A region of linear memory past the end
//! traps before the engine reaches it.

use ::alloc::vec::Vec;
use ::core::{f32::math as f32m, f64::math as f64m, mem::size_of};
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{Binary, Gemm, Instruction, Register, Type, Unary, Value},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::{Host, State, consts::STOP};

/// The frame of one entry, one slot per register.
#[derive(Copy, Clone)]
struct Frame(*mut u64);

impl Frame {
    /// Answers the bits `register` holds, zero above its type.
    fn get(self, register: Register) -> u64 {
        // SAFETY: the frame spans every register its record names.
        let bits = unsafe { self.0.add(register.index.to_usize()).read() };
        bits & self::ones(register.ty)
    }

    /// Writes `bits` into `register`, zero above its type.
    fn set(self, register: Register, bits: u64) {
        let bits = bits & self::ones(register.ty);
        // SAFETY: the frame spans every register its record names.
        unsafe { self.0.add(register.index.to_usize()).write(bits) };
    }
}

/// One element type of the BLAS-style engines, whose integers wrap.
trait Lane: Copy {
    /// Answers the element little-endian `bytes` hold.
    fn read(bytes: &[u8]) -> Self;

    /// Writes the element over `bytes`, little-endian.
    fn write(self, bytes: &mut [u8]);

    /// Answers `self + other`.
    fn add(self, other: Self) -> Self;

    /// Answers `self · other`.
    fn mul(self, other: Self) -> Self;

    /// Answers the element the low bytes of `bits` hold.
    fn of(bits: u64) -> Self {
        Self::read(&bits.to_le_bytes()[..size_of::<Self>()])
    }

    /// Answers the bits of the element, zero above it.
    fn bits(self) -> u64 {
        let mut word = [0; 8];
        self.write(&mut word[..size_of::<Self>()]);
        u64::from_le_bytes(word)
    }
}

lanes! {
    u32: u32::wrapping_add, u32::wrapping_mul;
    u64: u64::wrapping_add, u64::wrapping_mul;
    f32: ::core::ops::Add::add, ::core::ops::Mul::mul;
    f64: ::core::ops::Add::add, ::core::ops::Mul::mul;
}

/// Serves the instruction `ticket` of `record` over the frame at `frame`,
/// and answers zero, or `STOP` with the stop in the state.
pub(crate) extern "C" fn service(
    state: *mut State,
    frame: *mut u64,
    record: u32,
    ticket: u32,
) -> u32 {
    // SAFETY: the native code passes the state of the machine it runs on,
    // which the run borrows whole.
    let state = unsafe { &mut *state };
    let served = self::serve(state, Frame(frame), record, ticket);
    state.refresh();
    match served {
        Ok(()) => 0,
        Err(stop) => {
            state.stop = Some(stop);
            STOP
        }
    }
}

/// Serves one instruction over `frame`.
fn serve(
    state: &mut State,
    frame: Frame,
    record: u32,
    ticket: u32,
) -> Result<()> {
    let State {
        linear,
        globals,
        services,
        host,
        ..
    } = state;
    let served = services.get(record.to_usize());
    let Some(instruction) = served.and_then(|each| each.get(ticket.to_usize()))
    else {
        bail!(InvalidData, "ticket {ticket} lies outside record {record}")
    };
    match *instruction {
        Instruction::Host {
            import,
            ref arguments,
            ref results,
        } => {
            let given: Vec<_> = arguments
                .iter()
                .map(|&each| self::value(each.ty, frame.get(each)))
                .collect();
            let mut held: Vec<_> =
                results.iter().map(|each| self::value(each.ty, 0)).collect();
            self::host(host, linear, import, &given, &mut held)?;
            for (&to, &value) in results.iter().zip(&held) {
                frame.set(to, self::bits(value));
            }
        }
        Instruction::GlobalGet { to, global } => {
            let Some(&value) = globals.get(global.to_usize()) else {
                bail!(InvalidData, "global {global} lies past the end")
            };
            frame.set(to, self::bits(value));
        }
        Instruction::GlobalSet { global, from } => {
            let Some(held) = globals.get_mut(global.to_usize()) else {
                bail!(InvalidData, "global {global} lies past the end")
            };
            *held = self::value(from.ty, frame.get(from));
        }
        Instruction::MemoryGrow { to, pages } => {
            let before = self::grow(linear, frame.get(pages));
            frame.set(to, before.unwrap_or(u64::MAX));
        }
        Instruction::MemoryCopy { to, from, length } => {
            let length = frame.get(length);
            let from = self::span(linear, frame.get(from), length, 1)?;
            let to = self::span(linear, frame.get(to), length, 1)?;
            linear.copy_within(from..from + length.to_usize(), to);
        }
        Instruction::MemoryFill { to, value, length } => {
            let length = frame.get(length);
            let to = self::span(linear, frame.get(to), length, 1)?;
            let byte = frame.get(value).to_le_bytes()[0];
            linear[to..to + length.to_usize()].fill(byte);
        }
        Instruction::Exp { to, from } => {
            frame.set(to, self::exp(from.ty, frame.get(from)));
        }
        Instruction::Map {
            op,
            element,
            to,
            from,
            count,
        } => {
            let (count, n) = (frame.get(count), self::size(element));
            let from = self::span(linear, frame.get(from), count, n)?;
            let to = self::span(linear, frame.get(to), count, n)?;
            for k in 0..count.to_usize() {
                let x = self::word(&linear[from + k * n..][..n]);
                let y = self::unary(op, element, x);
                self::put(&mut linear[to + k * n..][..n], y);
            }
        }
        Instruction::Zip {
            op,
            element,
            to,
            a,
            b,
            count,
        } => {
            let (count, n) = (frame.get(count), self::size(element));
            let a = self::span(linear, frame.get(a), count, n)?;
            let b = self::span(linear, frame.get(b), count, n)?;
            let to = self::span(linear, frame.get(to), count, n)?;
            for k in 0..count.to_usize() {
                let x = self::word(&linear[a + k * n..][..n]);
                let y = self::word(&linear[b + k * n..][..n]);
                let z = self::binary(op, element, x, y)?;
                self::put(&mut linear[to + k * n..][..n], z);
            }
        }
        Instruction::Reduce {
            op,
            to,
            from,
            count,
        } => {
            let (count, n) = (frame.get(count), self::size(to.ty));
            let from = self::span(linear, frame.get(from), count, n)?;
            let mut held = frame.get(to);
            for k in 0..count.to_usize() {
                let x = self::word(&linear[from + k * n..][..n]);
                held = self::binary(op, to.ty, held, x)?;
            }
            frame.set(to, held);
        }
        Instruction::Dot { to, a, b, count } => {
            let (count, n) = (frame.get(count), self::size(to.ty));
            let a = self::span(linear, frame.get(a), count, n)?;
            let b = self::span(linear, frame.get(b), count, n)?;
            let held = frame.get(to);
            let sum =
                typed!(to.ty, dot(linear, [a, b], count.to_usize(), held));
            frame.set(to, sum);
        }
        Instruction::Axpy { alpha, x, y, count } => {
            let (count, n) = (frame.get(count), self::size(alpha.ty));
            let x = self::span(linear, frame.get(x), count, n)?;
            let y = self::span(linear, frame.get(y), count, n)?;
            let alpha_bits = frame.get(alpha);
            let count = count.to_usize();
            typed!(alpha.ty, axpy(linear, alpha_bits, [x, y], count));
        }
        Instruction::Gemm(Gemm {
            element,
            rows,
            columns,
            depth,
            a,
            b,
            c,
        }) => {
            let n = self::size(element);
            let [rows, columns, depth] =
                [rows, columns, depth].map(|each| frame.get(each));
            let a = (frame.get(a.address), frame.get(a.stride));
            let b = (frame.get(b.address), frame.get(b.stride));
            let c = (frame.get(c.address), frame.get(c.stride));
            let at = [
                self::matrix(linear, a, rows, depth, n)?,
                self::matrix(linear, b, depth, columns, n)?,
                self::matrix(linear, c, rows, columns, n)?,
            ];
            let strides = [a.1, b.1, c.1].map(ShortPrimitive::to_usize);
            let sizes = [rows, columns, depth].map(ShortPrimitive::to_usize);
            typed!(element, gemm(linear, at, strides, sizes))?;
        }
        Instruction::Softmax {
            element,
            to,
            from,
            count,
        } => {
            let (count, n) = (frame.get(count), self::size(element));
            let from = self::span(linear, frame.get(from), count, n)?;
            let to = self::span(linear, frame.get(to), count, n)?;
            let count = count.to_usize();
            let at = |base: usize, k: usize| base + k * n..base + k * n + n;
            let mut peak = self::below(element);
            for k in 0..count {
                let x = self::word(&linear[at(from, k)]);
                peak = self::binary(Binary::Max, element, peak, x)?;
            }
            let mut total = 0;
            for k in 0..count {
                let x = self::word(&linear[at(from, k)]);
                let x = self::binary(Binary::Sub, element, x, peak)?;
                let x = self::exp(element, x);
                total = self::binary(Binary::Add, element, total, x)?;
                self::put(&mut linear[at(to, k)], x);
            }
            for k in 0..count {
                let x = self::word(&linear[at(to, k)]);
                let x = self::binary(Binary::Div, element, x, total)?;
                self::put(&mut linear[at(to, k)], x);
            }
        }
        _ => bail!(InvalidData, "{instruction:?} reaches the engines"),
    }
    Ok(())
}

/// Answers the sum `held` adds the products of `a[k] · b[k]` to, in order.
fn dot<T: Lane>(
    linear: &[u8],
    [a, b]: [usize; 2],
    count: usize,
    held: u64,
) -> u64 {
    let n = size_of::<T>();
    let mut sum = T::of(held);
    for k in 0..count {
        let x = T::read(&linear[a + k * n..][..n]);
        let y = T::read(&linear[b + k * n..][..n]);
        sum = sum.add(x.mul(y));
    }
    sum.bits()
}

/// Writes `y[k] = y[k] + x[k] · alpha` over `count` elements.
fn axpy<T: Lane>(
    linear: &mut [u8],
    alpha: u64,
    [x, y]: [usize; 2],
    count: usize,
) {
    let n = size_of::<T>();
    let alpha = T::of(alpha);
    for k in 0..count {
        let item = T::read(&linear[x + k * n..][..n]);
        let place = &mut linear[y + k * n..][..n];
        T::read(place).add(item.mul(alpha)).write(place);
    }
}

/// Writes `c = a · b` row by row: each row of `c` sums the depth in order,
/// its columns side by side.
fn gemm<T: Lane>(
    linear: &mut [u8],
    [a, b, c]: [usize; 3],
    [line_a, line_b, line_c]: [usize; 3],
    [rows, columns, depth]: [usize; 3],
) -> Result<()> {
    let n = size_of::<T>();
    if columns == 0 {
        return Ok(());
    }
    let mut sums = Vec::new();
    if sums.try_reserve_exact(columns).is_err() {
        bail!(OutOfMemory, "a row of {columns} columns passes the host")
    }
    sums.resize(columns, T::of(0));
    for i in 0..rows {
        sums.fill(T::of(0));
        for k in 0..depth {
            let x = T::read(&linear[a + (i * line_a + k) * n..][..n]);
            let row = &linear[b + k * line_b * n..][..columns * n];
            for (sum, y) in sums.iter_mut().zip(row.chunks_exact(n)) {
                *sum = sum.add(x.mul(T::read(y)));
            }
        }
        let row = &mut linear[c + i * line_c * n..][..columns * n];
        for (sum, place) in sums.iter().zip(row.chunks_exact_mut(n)) {
            sum.write(place);
        }
    }
    Ok(())
}

/// Runs the import `import` on `arguments` through the answer of the consumer
/// over `linear` and writes its answers into `results`.
pub(crate) fn host(
    host: &mut Option<Host>,
    linear: &mut [u8],
    import: u32,
    arguments: &[Value],
    results: &mut [Value],
) -> Result<()> {
    let Some(Host(answer)) = host else {
        bail!(Unsupported, "import {import} lies outside this environment")
    };
    answer(linear, import, arguments, results)
}

/// Grows linear memory by `pages` and answers the count of pages before, or
/// `None` where the host holds too few bytes.
pub(crate) fn grow(linear: &mut Vec<u8>, pages: u64) -> Option<u64> {
    let before = linear.len().to_u64() / PAGE;
    let extra = usize::try_from(pages.checked_mul(PAGE)?).ok()?;
    let total = linear.len().checked_add(extra)?;
    linear.try_reserve_exact(extra).ok()?;
    linear.resize(total, 0);
    Some(before)
}

/// Answers the offset of the region of `count` elements of `n` bytes at
/// `at`, or the trap of a region past the end of linear memory.
fn span(linear: &[u8], at: u64, count: u64, n: usize) -> Result<usize> {
    if count == 0 {
        return Ok(0);
    }
    let end = count
        .checked_mul(n.to_u64())
        .and_then(|bytes| at.checked_add(bytes));
    if end.is_none_or(|end| end > linear.len().to_u64()) {
        bail!(Interrupted, "the region at {at} passes the end of memory")
    }
    Ok(at.to_usize())
}

/// Answers the offset of the matrix of `rows` rows of `width` elements of `n`
/// bytes at the address and the stride of `matrix`, or the trap of a matrix
/// past the end of linear memory.
fn matrix(
    linear: &[u8],
    (at, stride): (u64, u64),
    rows: u64,
    width: u64,
    n: usize,
) -> Result<usize> {
    if rows == 0 || width == 0 {
        return Ok(0);
    }
    let count = (rows - 1)
        .checked_mul(stride)
        .and_then(|lead| lead.checked_add(width));
    let Some(count) = count else {
        bail!(Interrupted, "the matrix at {at} passes the end of memory")
    };
    self::span(linear, at, count, n)
}

/// Answers `true` where `op` applies to values of `ty`.
pub(crate) const fn spells_unary(op: Unary, ty: Type) -> bool {
    let float = matches!(
        op,
        Unary::Abs
            | Unary::Neg
            | Unary::Sqrt
            | Unary::Ceil
            | Unary::Floor
            | Unary::Trunc
            | Unary::Nearest
    );
    float == ty.float()
}

/// Answers `true` where `op` applies to values of `ty`.
pub(crate) const fn spells_binary(op: Binary, ty: Type) -> bool {
    match op {
        Binary::Add | Binary::Sub | Binary::Mul => true,
        Binary::Div | Binary::Min | Binary::Max | Binary::Copysign => {
            ty.float()
        }
        _ => !ty.float(),
    }
}

/// Answers `op` over the bits `x` of `ty`.
fn unary(op: Unary, ty: Type, x: u64) -> u64 {
    let width = 8 * u32::from(ty.bytes().count());
    match (op, ty) {
        (_, Type::F32) => {
            let x = f32::from_bits(self::low(x));
            let y = match op {
                Unary::Abs => x.abs(),
                Unary::Neg => -x,
                Unary::Sqrt => f32m::sqrt(x),
                Unary::Ceil => f32m::ceil(x),
                Unary::Floor => f32m::floor(x),
                Unary::Trunc => f32m::trunc(x),
                _ => f32m::round_ties_even(x),
            };
            u64::from(y.to_bits())
        }
        (_, Type::F64) => {
            let x = f64::from_bits(x);
            let y = match op {
                Unary::Abs => x.abs(),
                Unary::Neg => -x,
                Unary::Sqrt => f64m::sqrt(x),
                Unary::Ceil => f64m::ceil(x),
                Unary::Floor => f64m::floor(x),
                Unary::Trunc => f64m::trunc(x),
                _ => f64m::round_ties_even(x),
            };
            y.to_bits()
        }
        (Unary::Clz, _) => u64::from(x.leading_zeros() - (64 - width)),
        (Unary::Ctz, _) => u64::from(x.trailing_zeros().min(width)),
        (Unary::Popcnt, _) => u64::from(x.count_ones()),
        (Unary::Eqz, _) => u64::from(x == 0),
        (Unary::Extend8S, _) => self::extend(x, 8).cast_unsigned(),
        (Unary::Extend16S, _) => self::extend(x, 16).cast_unsigned(),
        _ => self::extend(x, 32).cast_unsigned(),
    }
}

/// Answers `op` over the bits `a` and `b` of `ty`, or the trap of an integer
/// division by zero or past the range of `ty`.
fn binary(op: Binary, ty: Type, a: u64, b: u64) -> Result<u64> {
    let width = 8 * u32::from(ty.bytes().count());
    let (x, y) = (self::extend(a, width), self::extend(b, width));
    let k = self::low(b) % width;
    let least = i64::MIN >> (64 - width);
    Ok(match (op, ty) {
        (_, Type::F32) => {
            let (a, b) =
                (f32::from_bits(self::low(a)), f32::from_bits(self::low(b)));
            let c = match op {
                Binary::Add => a + b,
                Binary::Sub => a - b,
                Binary::Mul => a * b,
                Binary::Div => a / b,
                Binary::Min => a.minimum(b),
                Binary::Max => a.maximum(b),
                _ => a.copysign(b),
            };
            u64::from(c.to_bits())
        }
        (_, Type::F64) => {
            let (a, b) = (f64::from_bits(a), f64::from_bits(b));
            let c = match op {
                Binary::Add => a + b,
                Binary::Sub => a - b,
                Binary::Mul => a * b,
                Binary::Div => a / b,
                Binary::Min => a.minimum(b),
                Binary::Max => a.maximum(b),
                _ => a.copysign(b),
            };
            c.to_bits()
        }
        (Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU, _)
            if b == 0 || (op == Binary::DivS && x == least && y == -1) =>
        {
            bail!(Interrupted, "{op:?} traps over {a} and {b}")
        }
        (Binary::Add, _) => a.wrapping_add(b),
        (Binary::Sub, _) => a.wrapping_sub(b),
        (Binary::Mul, _) => a.wrapping_mul(b),
        (Binary::DivS, _) => (x / y).cast_unsigned(),
        (Binary::DivU, _) => a / b,
        (Binary::RemS, _) => x.wrapping_rem(y).cast_unsigned(),
        (Binary::RemU, _) => a % b,
        (Binary::And, _) => a & b,
        (Binary::Or, _) => a | b,
        (Binary::Xor, _) => a ^ b,
        (Binary::Shl, _) => a << k,
        (Binary::ShrS, _) => (x >> k).cast_unsigned(),
        (Binary::ShrU, _) => a >> k,
        (Binary::Rotl, _) => (a << k) | (a >> ((width - k) % width)),
        _ => (a >> k) | (a << ((width - k) % width)),
    })
}

/// Answers the bits of `e` raised to the float of `ty` the bits `x` hold.
fn exp(ty: Type, x: u64) -> u64 {
    match ty {
        Type::F32 => {
            u64::from(::libm::expf(f32::from_bits(self::low(x))).to_bits())
        }
        _ => ::libm::exp(f64::from_bits(x)).to_bits(),
    }
}

/// Answers the bits of `value`.
pub(crate) fn bits(value: Value) -> u64 {
    match value {
        Value::I32(n) | Value::F32(n) => u64::from(n),
        Value::I64(n) | Value::F64(n) => n,
    }
}

/// Answers the value of `ty` the bits hold.
pub(crate) fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(self::low(bits)),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(self::low(bits)),
        Type::F64 => Value::F64(bits),
    }
}

/// Answers the low `width` bits of `number` widened with their sign.
fn extend(number: u64, width: u32) -> i64 {
    (number << (64 - width)).cast_signed() >> (64 - width)
}

/// Answers the bits of negative infinity at the precision of `ty`.
fn below(ty: Type) -> u64 {
    match ty {
        Type::F32 => u64::from(f32::NEG_INFINITY.to_bits()),
        _ => f64::NEG_INFINITY.to_bits(),
    }
}

/// Answers the low 32 bits of `number`.
fn low(number: u64) -> u32 {
    let [a, b, c, d, ..] = number.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// Answers the bits one value of `ty` spans, each set.
fn ones(ty: Type) -> u64 {
    u64::MAX >> (64 - 8 * u32::from(ty.bytes().count()))
}

/// Writes the low bytes of `bits` over `bytes`, little-endian.
fn put(bytes: &mut [u8], bits: u64) {
    let count = bytes.len();
    bytes.copy_from_slice(&bits.to_le_bytes()[..count]);
}

/// Answers the bytes one element of `ty` spans.
fn size(ty: Type) -> usize {
    ty.bytes().count().to_usize()
}

/// Answers the little-endian word `bytes` hold.
fn word(bytes: &[u8]) -> u64 {
    let mut word = [0; 8];
    word[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(word)
}

/// Writes the `Lane` of each element type from its addition and its
/// multiplication.
macro lanes($($ty:ty: $add:path, $mul:path;)*) {
    $(impl Lane for $ty {
        fn read(bytes: &[u8]) -> Self {
            Self::from_le_bytes(bytes.try_into().unwrap_or_default())
        }

        fn write(self, bytes: &mut [u8]) {
            bytes.copy_from_slice(&self.to_le_bytes());
        }

        fn add(self, other: Self) -> Self {
            $add(self, other)
        }

        fn mul(self, other: Self) -> Self {
            $mul(self, other)
        }
    })*
}

/// Calls the engine `$f` at the `Lane` of the type `$ty`.
macro typed($ty:expr, $f:ident($($arg:expr),*)) {
    match $ty {
        Type::I32 => $f::<u32>($($arg),*),
        Type::I64 => $f::<u64>($($arg),*),
        Type::F32 => $f::<f32>($($arg),*),
        Type::F64 => $f::<f64>($($arg),*),
    }
}
