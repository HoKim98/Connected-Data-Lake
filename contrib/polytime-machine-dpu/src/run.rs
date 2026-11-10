//! A run of the image on one simulated core: each step runs one instruction
//! over the general and the vector registers, the flags and the regions of
//! the run.

use ::core::cmp::Ordering;

use ::polytime_core::{
    Result,
    ir::{Bytes, Type},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{FloatPrimitive, SplitPrimitive, U64Primitive},
};

use crate::{
    a64::{Alu, Cvt, Fp1, Fp2, Kind, Offset, Op, Target, Update},
    consts::{ABSENT, EXCHANGE, GLOBALS, LR, MEMORY, REGION, SP, ZR},
};

/// One run over its regions: the image, linear memory, the globals, the
/// exchange area and the stack.
pub(crate) struct Run<'a> {
    /// The instructions of the image, by word.
    ops: &'a [Op],
    /// The regions of the run, region `k + 1` at `k`.
    regions: [&'a mut [u8]; 5],
    /// The general registers, register 31 aside.
    x: [u64; 32],
    /// The stack pointer.
    sp: u64,
    /// The low 64 bits of each vector register.
    v: [u64; 32],
    /// The flags `N`, `Z`, `C` and `V`.
    nzcv: [bool; 4],
}

impl<'a> Run<'a> {
    /// Answers the run of `ops` over `regions`: the reserved registers hold
    /// the addresses of linear memory, the globals and the exchange area, and
    /// the stack pointer the top of the stack.
    pub(crate) fn new(ops: &'a [Op], regions: [&'a mut [u8]; 5]) -> Self {
        let mut x = [0; 32];
        for (register, region) in
            [MEMORY, GLOBALS, EXCHANGE].into_iter().zip(2..)
        {
            x[usize::from(register)] = region << REGION;
        }
        let sp = (5 << REGION) + regions[4].len().to_u64();
        Self {
            ops,
            regions,
            x,
            sp,
            v: [0; 32],
            nzcv: [false; 4],
        }
    }

    /// Runs from the word `entry` up to the return to the caller of the run,
    /// whose link register holds zero.
    pub(crate) fn run(&mut self, entry: usize) -> Result<()> {
        let mut at = entry;
        loop {
            let Some(&op) = self.ops.get(at) else {
                bail!(Interrupted, "the run leaves the code at word {at}")
            };
            match self.step(op, at)? {
                Some(next) => at = next,
                None => return Ok(()),
            }
        }
    }

    /// Runs `op` at the word `at` and answers the word of the next
    /// instruction, or `None` at the return to the caller of the run.
    fn step(&mut self, op: Op, at: usize) -> Result<Option<usize>> {
        match op {
            Op::Movz(rd, imm, hw) => {
                self.set(rd, Type::I64, u64::from(imm) << (16 * hw));
            }
            Op::Movk(rd, imm, hw) => {
                let kept = self.get(rd) & !(0xffff << (16 * hw));
                self.set(rd, Type::I64, kept | u64::from(imm) << (16 * hw));
            }
            Op::Imm(op, ty, rd, rn, imm) => {
                let value = self.alu(op, ty, self.base(rn), imm.into());
                match op {
                    Alu::Adds | Alu::Subs => self.set(rd, ty, value),
                    _ if rd == SP => self.sp = value,
                    _ => self.set(rd, ty, value),
                }
            }
            Op::Alu(op, ty, rd, rn, rm) => {
                let value = self.alu(op, ty, self.get(rn), self.get(rm));
                self.set(rd, ty, value);
            }
            Op::Madd(ty, rd, rn, rm, ra) | Op::Msub(ty, rd, rn, rm, ra) => {
                let product = self.get(rn).wrapping_mul(self.get(rm));
                let product = match op {
                    Op::Msub(..) => product.wrapping_neg(),
                    _ => product,
                };
                self.set(rd, ty, self.get(ra).wrapping_add(product));
            }
            Op::Clz(ty, rd, rn) => {
                let zeros = (self.get(rn) & self::mask(ty)).leading_zeros();
                self.set(rd, ty, u64::from(zeros) - (64 - self::width(ty)));
            }
            Op::Rbit(ty, rd, rn) => {
                let bits =
                    self.get(rn).reverse_bits() >> (64 - self::width(ty));
                self.set(rd, ty, bits);
            }
            Op::Sbfm(ty, rd, rn, bits) => {
                self.set(rd, ty, self::extend(self.get(rn), bits.into()));
            }
            Op::Csel(ty, rd, rn, rm, cond)
            | Op::Csinc(ty, rd, rn, rm, cond) => {
                let inc = u64::from(matches!(op, Op::Csinc(..)));
                let value = if self.holds(cond) {
                    self.get(rn)
                } else {
                    self.get(rm).wrapping_add(inc)
                };
                self.set(rd, ty, value);
            }
            Op::Bl(to) => {
                self.x[usize::from(LR)] = self::code(at + 1);
                return Ok(Some(self::at(to)));
            }
            Op::B(to) => return Ok(Some(self::at(to))),
            Op::Bcond(cond, to) if self.holds(cond) => {
                return Ok(Some(self::at(to)));
            }
            Op::Cbz(ty, rt, to) if self.get(rt) & self::mask(ty) == 0 => {
                return Ok(Some(self::at(to)));
            }
            Op::Cbnz(ty, rt, to) if self.get(rt) & self::mask(ty) != 0 => {
                return Ok(Some(self::at(to)));
            }
            Op::Bcond(..) | Op::Cbz(..) | Op::Cbnz(..) | Op::Dmb => {}
            Op::Blr(rn) => {
                let to = self.landing(self.get(rn))?;
                self.x[usize::from(LR)] = self::code(at + 1);
                return Ok(Some(to));
            }
            Op::Ret => {
                return match self.get(LR) {
                    0 => Ok(None),
                    lr => self.landing(lr).map(Some),
                };
            }
            Op::Brk(ABSENT) => {
                bail!(
                    Unsupported,
                    "a call reaches a record outside this machine"
                )
            }
            Op::Brk(_) => bail!(Interrupted, "the guest traps"),
            Op::Adr(rd, to) => {
                self.set(rd, Type::I64, self::code(self::at(to)))
            }
            Op::Ldr(kind, rt, rn, offset) => {
                let (address, bytes) =
                    (self.address(kind, rn, offset), kind.bytes());
                let bits = self::word(self.place(address, bytes, false)?);
                match kind.opc() {
                    2 => self.set(rt, Type::I64, self::extend(bits, 8 * bytes)),
                    3 => self.set(rt, Type::I32, self::extend(bits, 8 * bytes)),
                    _ if kind.float() => self.v[usize::from(rt)] = bits,
                    _ => self.set(rt, Type::I64, bits),
                }
            }
            Op::Str(kind, rt, rn, offset) => {
                let (address, bytes) =
                    (self.address(kind, rn, offset), kind.bytes());
                let bits = if kind.float() {
                    self.v[usize::from(rt)]
                } else {
                    self.get(rt)
                };
                self::put(self.place(address, bytes, true)?, bits);
            }
            Op::Ldar(bytes, rt, rn) => {
                let bits =
                    self::word(self.aligned(self.base(rn), bytes, false)?);
                self.set(rt, Type::I64, bits);
            }
            Op::Stlr(bytes, rt, rn) => {
                let bits = self.get(rt);
                self::put(self.aligned(self.base(rn), bytes, true)?, bits);
            }
            Op::Atomic(op, bytes, rs, rt, rn) => {
                let operand = self.get(rs);
                let place = self.aligned(self.base(rn), bytes, true)?;
                let old = self::word(place);
                let new = match op {
                    Update::Add => old.wrapping_add(operand),
                    Update::Clr => old & !operand,
                    Update::Eor => old ^ operand,
                    Update::Set => old | operand,
                    Update::Swp => operand,
                };
                self::put(place, new);
                self.set(rt, Type::I64, old);
            }
            Op::Cas(bytes, rs, rt, rn) => {
                let (expected, replacement) = (self.get(rs), self.get(rt));
                let place = self.aligned(self.base(rn), bytes, true)?;
                let old = self::word(place);
                if old == self::word(&expected.to_le_bytes()[..place.len()]) {
                    self::put(place, replacement);
                }
                self.set(rs, Type::I64, old);
            }
            Op::Fp2(op, ty, rd, rn, rm) => {
                let (a, b) = (self.v[usize::from(rn)], self.v[usize::from(rm)]);
                self.v[usize::from(rd)] = float!(ty, |a, b| match op {
                    Fp2::Mul => a * b,
                    Fp2::Div => a / b,
                    Fp2::Add => a + b,
                    Fp2::Sub => a - b,
                    Fp2::Max => a.maximum(b),
                    Fp2::Min => a.minimum(b),
                });
            }
            Op::Fp1(op, ty, rd, rn) => {
                let (a, mask) = (self.v[usize::from(rn)], self::mask(ty));
                self.v[usize::from(rd)] = match (op, ty) {
                    (Fp1::Abs, _) => a & (mask >> 1),
                    (Fp1::Neg, _) => (a ^ !(mask >> 1)) & mask,
                    (Fp1::Fcvt, Type::F64) => {
                        u64::from(f64::from_bits(a).to_f32_rounded().to_bits())
                    }
                    (Fp1::Fcvt, _) => {
                        f64::from(f32::from_bits(a.low_half())).to_bits()
                    }
                    _ => float!(ty, use math, |a| match op {
                        Fp1::Sqrt => math::sqrt(a),
                        Fp1::Frintn => math::round_ties_even(a),
                        Fp1::Frintp => math::ceil(a),
                        Fp1::Frintm => math::floor(a),
                        _ => math::trunc(a),
                    }),
                };
            }
            Op::Fcmp(ty, rn, rm) => {
                let (a, b) = (self.v[usize::from(rn)], self.v[usize::from(rm)]);
                let order = match ty {
                    Type::F64 => {
                        f64::from_bits(a).partial_cmp(&f64::from_bits(b))
                    }
                    _ => {
                        let (a, b) = (a.low_half(), b.low_half());
                        f32::from_bits(a).partial_cmp(&f32::from_bits(b))
                    }
                };
                self.nzcv = match order {
                    Some(Ordering::Less) => [true, false, false, false],
                    Some(Ordering::Equal) => [false, true, true, false],
                    Some(Ordering::Greater) => [false, false, true, false],
                    None => [false, false, true, true],
                };
            }
            Op::Fmov(ty, rd, rn) if ty.float() => {
                self.v[usize::from(rd)] = self.get(rn) & self::mask(ty);
            }
            Op::Fmov(ty, rd, rn) => self.set(rd, ty, self.v[usize::from(rn)]),
            Op::Cvt(op, to, from, rd, rn) if to.float() => {
                let bits = self::convert(op, to, from, self.get(rn));
                self.v[usize::from(rd)] = bits;
            }
            Op::Cvt(op, to, from, rd, rn) => {
                let bits = self.v[usize::from(rn)];
                self.set(rd, to, self::convert(op, to, from, bits));
            }
            Op::Cnt(rd, rn) => {
                let bytes = self.v[usize::from(rn)].to_le_bytes();
                let counts =
                    bytes.map(|byte| byte.count_ones().low_half().low_half());
                self.v[usize::from(rd)] = u64::from_le_bytes(counts);
            }
            Op::Addv(rd, rn) => {
                let bytes = self.v[usize::from(rn)].to_le_bytes();
                let sum = bytes.into_iter().fold(0, u8::wrapping_add);
                self.v[usize::from(rd)] = sum.into();
            }
        }
        Ok(Some(at + 1))
    }

    /// Answers the bits of the general register `r` as an operand.
    fn get(&self, r: u8) -> u64 {
        if r == ZR { 0 } else { self.x[usize::from(r)] }
    }

    /// Writes the bits of `value` the width of `ty` spans into the general
    /// register `r`, zero bits above them.
    fn set(&mut self, r: u8, ty: Type, value: u64) {
        if r != ZR {
            self.x[usize::from(r)] = value & self::mask(ty);
        }
    }

    /// Answers the bits of the general register `r` as a base.
    fn base(&self, r: u8) -> u64 {
        if r == SP {
            self.sp
        } else {
            self.x[usize::from(r)]
        }
    }

    /// Answers the address an access of `kind` at `rn` plus `offset` reaches.
    fn address(&self, kind: Kind, rn: u8, offset: Offset) -> u64 {
        let offset = match offset {
            Offset::Imm(index) => u64::from(index) * kind.bytes(),
            Offset::Reg(rm, scaled) => {
                self.get(rm)
                    << (u32::from(scaled) * kind.bytes().trailing_zeros())
            }
        };
        self.base(rn).wrapping_add(offset)
    }

    /// Answers `true` where the flags hold `cond`.
    fn holds(&self, cond: u8) -> bool {
        let [n, z, c, v] = self.nzcv;
        let holds = match cond >> 1 {
            0 => z,
            1 => c,
            2 => n,
            3 => v,
            4 => c && !z,
            5 => n == v,
            6 => n == v && !z,
            _ => true,
        };
        holds != (cond & 1 == 1 && cond != 15)
    }

    /// Answers the operation `op` of `a` and `b` at the width of `ty`, and
    /// writes the flags of `Alu::Adds` and `Alu::Subs`.
    fn alu(&mut self, op: Alu, ty: Type, a: u64, b: u64) -> u64 {
        let (bits, mask) = (self::width(ty), self::mask(ty));
        let (a, b) = (a & mask, b & mask);
        let (x, y) = (self::extend(a, bits), self::extend(b, bits));
        let count = b % bits;
        match op {
            Alu::Add | Alu::Adds | Alu::Sub | Alu::Subs => {
                // a subtraction adds the complement and a carry of one
                let sub = matches!(op, Alu::Sub | Alu::Subs);
                let b = if sub { !b & mask } else { b };
                let sum = u128::from(a) + u128::from(b) + u128::from(sub);
                let value = sum.low_half() & mask;
                if matches!(op, Alu::Adds | Alu::Subs) {
                    let sign = 1 << (bits - 1);
                    let overflow = (a ^ value) & (b ^ value) & sign != 0;
                    let carry = sum >> bits != 0;
                    self.nzcv =
                        [value & sign != 0, value == 0, carry, overflow];
                }
                value
            }
            Alu::And => a & b,
            Alu::Bic => a & !b,
            Alu::Orr => a | b,
            Alu::Orn => a | !b,
            Alu::Eor => a ^ b,
            Alu::Udiv => a.checked_div(b).unwrap_or_default(),
            Alu::Sdiv if y == 0 => 0,
            Alu::Sdiv => x
                .cast_signed()
                .wrapping_div(y.cast_signed())
                .cast_unsigned(),
            Alu::Lslv => a << count,
            Alu::Lsrv => a >> count,
            Alu::Asrv => (x.cast_signed() >> count).cast_unsigned(),
            Alu::Rorv if count == 0 => a,
            Alu::Rorv => a >> count | a << (bits - count),
        }
    }

    /// Answers the `bytes` bytes at `address`, or the stop of an access
    /// outside the regions or of a write into the image.
    fn place(
        &mut self,
        address: u64,
        bytes: u64,
        write: bool,
    ) -> Result<&mut [u8]> {
        let region = usize::try_from(address >> REGION).ok();
        let region = region.and_then(|k| k.checked_sub(1));
        let region = region.filter(|&k| !write || k != 0);
        let start = usize::try_from(address % (1 << REGION)).ok();
        let range = start.zip(usize::try_from(bytes).ok());
        let range =
            range.and_then(|(start, n)| Some(start..start.checked_add(n)?));
        let region = region.and_then(|k| self.regions.get_mut(k));
        match region
            .zip(range)
            .and_then(|(region, range)| region.get_mut(range))
        {
            Some(place) => Ok(place),
            None => bail!(
                Interrupted,
                "{bytes} bytes at {address:#x} lie outside the regions of the run"
            ),
        }
    }

    /// Answers the bytes at `address` of an access of the acquire and release
    /// forms, or the stop of an access off its alignment.
    fn aligned(
        &mut self,
        address: u64,
        bytes: Bytes,
        write: bool,
    ) -> Result<&mut [u8]> {
        let count = u64::from(bytes.count());
        if !address.is_multiple_of(count) {
            bail!(
                Interrupted,
                "{count} bytes at {address:#x} lie off their alignment"
            )
        }
        self.place(address, count, write)
    }

    /// Answers the word of the code at `address`, or the stop of a transfer
    /// outside the code.
    fn landing(&self, address: u64) -> Result<usize> {
        let word = usize::try_from((address % (1 << REGION)) >> 2).ok();
        match word.filter(|_| address >> REGION == 1 && address % 4 == 0) {
            Some(word) => Ok(word),
            None => bail!(
                Interrupted,
                "a transfer reaches {address:#x} outside the code"
            ),
        }
    }
}

/// Answers the address of the word `word` of the code.
fn code(word: usize) -> u64 {
    1 << REGION | word.to_u64() << 2
}

/// Answers the word a linked transfer reaches.
const fn at(to: Target) -> usize {
    match to {
        Target::At(word) => word,
        _ => usize::MAX,
    }
}

/// Answers the bits of a register of the width of `ty`.
const fn width(ty: Type) -> u64 {
    match ty.bytes() {
        Bytes::Eight => 64,
        _ => 32,
    }
}

/// Answers the mask of the bits of a register of the width of `ty`.
const fn mask(ty: Type) -> u64 {
    u64::MAX >> (64 - self::width(ty))
}

/// Answers the low `bits` bits of `number` widened with their sign.
const fn extend(number: u64, bits: u64) -> u64 {
    ((number << (64 - bits)).cast_signed() >> (64 - bits)).cast_unsigned()
}

/// Answers the little-endian word `bytes` hold.
pub(crate) fn word(bytes: &[u8]) -> u64 {
    let mut word = [0; 8];
    word[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(word)
}

/// Writes the low bytes of `bits` over `bytes`, little-endian.
fn put(bytes: &mut [u8], bits: u64) {
    let count = bytes.len();
    bytes.copy_from_slice(&bits.to_le_bytes()[..count]);
}

/// Answers the bits the conversion `op` writes into a register of `to` from
/// the bits `a` of a register of `from`.
#[expect(
    clippy::as_conversions,
    reason = "`as` rounds to nearest and saturates as the A64 conversions do"
)]
fn convert(op: Cvt, to: Type, from: Type, a: u64) -> u64 {
    let x = match from {
        Type::F64 => f64::from_bits(a),
        _ => f64::from(f32::from_bits(a.low_half())),
    };
    let n = self::extend(a, self::width(from)).cast_signed();
    let u = a & self::mask(from);
    match (op, to) {
        (Cvt::Scvtf, Type::F64) => (n as f64).to_bits(),
        (Cvt::Scvtf, _) => u64::from((n as f32).to_bits()),
        (Cvt::Ucvtf, Type::F64) => (u as f64).to_bits(),
        (Cvt::Ucvtf, _) => u64::from((u as f32).to_bits()),
        (Cvt::Fcvtzs, Type::I64) => (x as i64).cast_unsigned(),
        (Cvt::Fcvtzs, _) => u64::from((x as i32).cast_unsigned()),
        (Cvt::Fcvtzu, Type::I64) => x as u64,
        (Cvt::Fcvtzu, _) => u64::from(x as u32),
    }
}

/// Answers the bits of `$body` over the floats of `$ty` the bits of each `$x`
/// hold, the float functions of that width standing as `$math`.
macro float($ty:expr, $(use $math:ident,)? |$($x:ident),*| $body:expr) {
    match $ty {
        Type::F64 => {
            $(use ::core::f64::math as $math;)?
            $(let $x = f64::from_bits($x);)*
            ($body).to_bits()
        }
        _ => {
            $(use ::core::f32::math as $math;)?
            $(let $x = f32::from_bits($x.low_half());)*
            u64::from(($body).to_bits())
        }
    }
}
