//! Integer bit knowledge and signed/unsigned bounds at both BPF widths.

use super::Instruction;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Number {
    pub value: u64,
    pub mask: u64,
    pub lo: u64,
    pub hi: u64,
    slo: i64,
    shi: i64,
    lo32: u32,
    hi32: u32,
    slo32: i32,
    shi32: i32,
}

impl Number {
    pub fn loaded(width: usize, signed: bool) -> Self {
        if width == 8 {
            return Self::unknown();
        }
        let bits = width * 8;
        let value = Self::bits(0, (1u64 << bits) - 1);
        if signed {
            Self {
                slo: -(1i64 << (bits - 1)),
                shi: (1i64 << (bits - 1)) - 1,
                ..Self::unknown()
            }
            .normalize()
            .unwrap()
        } else {
            value
        }
    }

    pub fn unknown() -> Self {
        Self {
            value: 0,
            mask: u64::MAX,
            lo: 0,
            hi: u64::MAX,
            slo: i64::MIN,
            shi: i64::MAX,
            lo32: 0,
            hi32: u32::MAX,
            slo32: i32::MIN,
            shi32: i32::MAX,
        }
    }

    pub fn constant(value: u64) -> Self {
        Self {
            value,
            mask: 0,
            lo: value,
            hi: value,
            slo: value as i64,
            shi: value as i64,
            lo32: value as u32,
            hi32: value as u32,
            slo32: value as i32,
            shi32: value as i32,
        }
    }

    pub fn exact(self) -> Option<u64> {
        (self.mask == 0).then_some(self.value)
    }

    pub fn signed_range(minimum: i32, maximum: i32) -> Self {
        Self {
            slo: i64::from(minimum),
            shi: i64::from(maximum),
            slo32: minimum,
            shi32: maximum,
            ..Self::unknown()
        }
        .normalize()
        .unwrap()
    }

    pub fn widened(self, previous: Self) -> Self {
        let mask = self.mask | previous.mask | (self.value ^ previous.value);
        Self {
            value: self.value & !mask,
            mask,
            lo: if self.lo < previous.lo {
                0
            } else {
                previous.lo
            },
            hi: if self.hi > previous.hi {
                u64::MAX
            } else {
                previous.hi
            },
            slo: if self.slo < previous.slo {
                i64::MIN
            } else {
                previous.slo
            },
            shi: if self.shi > previous.shi {
                i64::MAX
            } else {
                previous.shi
            },
            lo32: if self.lo32 < previous.lo32 {
                0
            } else {
                previous.lo32
            },
            hi32: if self.hi32 > previous.hi32 {
                u32::MAX
            } else {
                previous.hi32
            },
            slo32: if self.slo32 < previous.slo32 {
                i32::MIN
            } else {
                previous.slo32
            },
            shi32: if self.shi32 > previous.shi32 {
                i32::MAX
            } else {
                previous.shi32
            },
        }
        .normalize()
        .unwrap_or_else(Self::unknown)
    }

    pub fn intersect(mut self, other: Self, low_only: bool) -> Option<Self> {
        if low_only {
            self.intersect_bits(
                other.value as u32 as u64,
                other.mask | (!0u64 << 32),
            )?;
        } else {
            self.intersect_bits(other.value, other.mask)?;
            self.lo = self.lo.max(other.lo);
            self.hi = self.hi.min(other.hi);
            self.slo = self.slo.max(other.slo);
            self.shi = self.shi.min(other.shi);
        }
        self.lo32 = self.lo32.max(other.lo32);
        self.hi32 = self.hi32.min(other.hi32);
        self.slo32 = self.slo32.max(other.slo32);
        self.shi32 = self.shi32.min(other.shi32);
        self.normalize()
    }

    pub fn signed_bounds(self) -> (i64, i64) {
        (self.slo, self.shi)
    }

    pub fn signed_bounds32(self) -> (i32, i32) {
        (self.slo32, self.shi32)
    }

    pub fn displaced(self, offset: i64) -> Self {
        Self::arithmetic(
            self,
            Self::constant(offset as u64),
            Instruction {
                code: 0x07,
                dst: 0,
                src: 0,
                off: 0,
                imm: 0,
            },
        )
    }

    fn bits(value: u64, mask: u64) -> Self {
        Self {
            value: value & !mask,
            mask,
            ..Self::unknown()
        }
        .normalize()
        .unwrap()
    }

    fn intersect_bits(&mut self, value: u64, mask: u64) -> Option<()> {
        if (self.value ^ value) & !(self.mask | mask) != 0 {
            return None;
        }
        self.mask &= mask;
        self.value = (self.value | value) & !self.mask;
        Some(())
    }

    fn interval_bits(lo: u64, hi: u64) -> (u64, u64) {
        let width = 64 - (lo ^ hi).leading_zeros();
        let mask = if width == 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        (lo & !mask, mask)
    }

    fn normalize(mut self) -> Option<Self> {
        // Each iteration intersects sound over-approximations. An early
        // fixed iteration bound retains the current conservative result.
        for _ in 0..8 {
            let old = self;
            self.lo = self.lo.max(self.value);
            self.hi = self.hi.min(self.value | self.mask);
            self.lo32 = self.lo32.max(self.value as u32);
            self.hi32 = self.hi32.min((self.value | self.mask) as u32);
            self.slo =
                self.slo.max((self.value | (self.mask & (1 << 63))) as i64);
            self.shi =
                self.shi.min((self.value | (self.mask & !(1 << 63))) as i64);
            self.slo32 = self.slo32.max(
                (self.value as u32 | (self.mask as u32 & (1 << 31))) as i32,
            );
            self.shi32 = self.shi32.min(
                (self.value as u32 | (self.mask as u32 & !(1 << 31))) as i32,
            );
            if self.slo >= 0 || self.shi < 0 {
                self.lo = self.lo.max(self.slo as u64);
                self.hi = self.hi.min(self.shi as u64);
            }
            if self.lo >= 1 << 63 || self.hi < 1 << 63 {
                self.slo = self.slo.max(self.lo as i64);
                self.shi = self.shi.min(self.hi as i64);
            }
            if self.slo32 >= 0 || self.shi32 < 0 {
                self.lo32 = self.lo32.max(self.slo32 as u32);
                self.hi32 = self.hi32.min(self.shi32 as u32);
            }
            if self.lo32 >= 1 << 31 || self.hi32 < 1 << 31 {
                self.slo32 = self.slo32.max(self.lo32 as i32);
                self.shi32 = self.shi32.min(self.hi32 as i32);
            }
            if self.slo < 0 && self.shi >= 0 {
                if self.hi < self.slo as u64 {
                    self.slo = 0;
                }
                if self.lo > self.shi as u64 {
                    self.shi = -1;
                }
            }
            if self.slo32 < 0 && self.shi32 >= 0 {
                if self.hi32 < self.slo32 as u32 {
                    self.slo32 = 0;
                }
                if self.lo32 > self.shi32 as u32 {
                    self.shi32 = -1;
                }
            }
            if self.lo >> 32 == self.hi >> 32 {
                self.lo32 = self.lo32.max(self.lo as u32);
                self.hi32 = self.hi32.min(self.hi as u32);
                self.lo = (self.lo & !0xffff_ffff) | self.lo32 as u64;
                self.hi = (self.hi & !0xffff_ffff) | self.hi32 as u64;
            }
            if self.lo > self.hi
                || self.lo32 > self.hi32
                || self.slo > self.shi
                || self.slo32 > self.shi32
            {
                return None;
            }
            let (v, m) = Self::interval_bits(self.lo, self.hi);
            self.intersect_bits(v, m)?;
            let (v, m) =
                Self::interval_bits(self.lo32 as u64, self.hi32 as u64);
            self.intersect_bits(v, m | !0xffff_ffff)?;
            if self == old {
                break;
            }
        }
        Some(self)
    }

    pub fn narrow(self) -> Self {
        let mut result =
            Self::bits(self.value as u32 as u64, self.mask as u32 as u64);
        result.lo = self.lo32 as u64;
        result.hi = self.hi32 as u64;
        result.slo32 = self.slo32;
        result.shi32 = self.shi32;
        result.normalize().unwrap()
    }

    pub fn resized(self, width: usize, signed: bool) -> Self {
        if width == 8 {
            return self;
        }
        let bits = width * 8;
        let mask = (1u64 << bits) - 1;
        let mut result = if width == 4 {
            self.narrow()
        } else {
            Self::bits(self.value & mask, self.mask & mask)
        };
        if self.lo >> bits == self.hi >> bits {
            result.lo = self.lo & mask;
            result.hi = self.hi & mask;
            result = result.normalize().unwrap();
        }
        if signed {
            let sign = 1u64 << (bits - 1);
            let (lo, hi) = if result.hi < sign {
                (result.lo as i64, result.hi as i64)
            } else if result.lo >= sign {
                (
                    result.lo as i64 - (1i64 << bits),
                    result.hi as i64 - (1i64 << bits),
                )
            } else {
                (-(sign as i64), sign as i64 - 1)
            };
            let shift = 64 - bits;
            result = Self::bits(
                ((result.value << shift) as i64 >> shift) as u64,
                ((result.mask << shift) as i64 >> shift) as u64,
            );
            result.slo = lo;
            result.shi = hi;
        }
        result.normalize().unwrap()
    }

    pub fn moved(self, i: Instruction) -> Self {
        let mut result = self;
        if i.off != 0 {
            result = self.resized(i.off as usize / 8, true);
        }
        if i.code & 7 == 4 {
            result.narrow()
        } else {
            result
        }
    }

    pub fn arithmetic(mut a: Self, mut b: Self, i: Instruction) -> Self {
        let wide = i.code & 7 == 7;
        let op = i.code & 0xf0;
        if matches!(op, 0x60 | 0x70 | 0xc0)
            && b.hi >= if wide { 64 } else { 32 }
        {
            return Self::unknown();
        }
        if let (Some(a), Some(b)) = (a.exact(), b.exact()) {
            return Self::constant(super::arithmetic(a, b, i));
        }
        if !wide && op != 0xd0 {
            a = a.narrow();
            b = b.narrow();
        }
        let mut result = match op {
            0 | 0x10 => {
                let v = if op == 0 {
                    a.value.wrapping_add(b.value)
                } else {
                    a.value.wrapping_sub(b.value)
                };
                let m = if op == 0 {
                    (a.mask.wrapping_add(b.mask).wrapping_add(v) ^ v)
                        | a.mask
                        | b.mask
                } else {
                    (v.wrapping_add(a.mask) ^ v.wrapping_sub(b.mask))
                        | a.mask
                        | b.mask
                };
                let mut r = Self::bits(v, m);
                let unsigned32 = if op == 0 {
                    a.lo32.checked_add(b.lo32).zip(a.hi32.checked_add(b.hi32))
                } else {
                    a.lo32.checked_sub(b.hi32).zip(a.hi32.checked_sub(b.lo32))
                };
                if let Some((lo, hi)) = unsigned32 {
                    r.lo32 = lo;
                    r.hi32 = hi;
                }
                let signed32 = if op == 0 {
                    a.slo32
                        .checked_add(b.slo32)
                        .zip(a.shi32.checked_add(b.shi32))
                } else {
                    a.slo32
                        .checked_sub(b.shi32)
                        .zip(a.shi32.checked_sub(b.slo32))
                };
                if let Some((lo, hi)) = signed32 {
                    r.slo32 = lo;
                    r.shi32 = hi;
                }
                if wide {
                    let unsigned = if op == 0 {
                        a.lo.checked_add(b.lo).zip(a.hi.checked_add(b.hi))
                    } else {
                        a.lo.checked_sub(b.hi).zip(a.hi.checked_sub(b.lo))
                    };
                    if let Some((lo, hi)) = unsigned {
                        r.lo = lo;
                        r.hi = hi;
                    }
                    let signed = if op == 0 {
                        a.slo.checked_add(b.slo).zip(a.shi.checked_add(b.shi))
                    } else {
                        a.slo.checked_sub(b.shi).zip(a.shi.checked_sub(b.slo))
                    };
                    if let Some((lo, hi)) = signed {
                        r.slo = lo;
                        r.shi = hi;
                    }
                }
                r
            }
            0x40 => {
                let v = a.value | b.value;
                Self::bits(v, (a.mask | b.mask) & !v)
            }
            0x50 => {
                let v = a.value & b.value;
                Self::bits(v, (a.value | a.mask) & (b.value | b.mask) & !v)
            }
            0xa0 => Self::bits(a.value ^ b.value, a.mask | b.mask),
            0x60 | 0x70 | 0xc0 if b.exact().is_some() => {
                let shift = b.value as u32 % if wide { 64 } else { 32 };
                match op {
                    0x60 => {
                        let mut r =
                            Self::bits(a.value << shift, a.mask << shift);
                        if a.hi <= u64::MAX >> shift {
                            r.lo = a.lo << shift;
                            r.hi = a.hi << shift;
                        }
                        if a.slo >= i64::MIN >> shift
                            && a.shi <= i64::MAX >> shift
                        {
                            r.slo = a.slo << shift;
                            r.shi = a.shi << shift;
                        }
                        if shift < 32 {
                            if a.hi32 <= u32::MAX >> shift {
                                r.lo32 = a.lo32 << shift;
                                r.hi32 = a.hi32 << shift;
                            }
                            if a.slo32 >= i32::MIN >> shift
                                && a.shi32 <= i32::MAX >> shift
                            {
                                r.slo32 = a.slo32 << shift;
                                r.shi32 = a.shi32 << shift;
                            }
                        }
                        r
                    }
                    0x70 => {
                        let mut r =
                            Self::bits(a.value >> shift, a.mask >> shift);
                        r.lo = a.lo >> shift;
                        r.hi = a.hi >> shift;
                        r
                    }
                    _ if wide => {
                        let mut r = Self::bits(
                            (a.value as i64 >> shift) as u64,
                            (a.mask as i64 >> shift) as u64,
                        );
                        r.slo = a.slo >> shift;
                        r.shi = a.shi >> shift;
                        r
                    }
                    _ => {
                        let mut r = Self::bits(
                            (a.value as i32 >> shift) as u32 as u64,
                            (a.mask as i32 >> shift) as u32 as u64,
                        );
                        r.slo32 = a.slo32 >> shift;
                        r.shi32 = a.shi32 >> shift;
                        r
                    }
                }
            }
            0x20 => {
                let (mut av, mut am, mut bv, mut bm) =
                    (a.value, a.mask, b.value, b.mask);
                let (mut value, mut mask) = (0u64, 0u64);
                while av | am != 0 {
                    if (av | am) & 1 != 0 {
                        let sum = value.wrapping_add(bv);
                        let sum_mask =
                            (mask.wrapping_add(bm).wrapping_add(sum) ^ sum)
                                | mask
                                | bm;
                        let sum_value = sum & !sum_mask;
                        if av & 1 != 0 {
                            value = sum_value;
                            mask = sum_mask;
                        } else {
                            mask |= sum_mask | (value ^ sum_value);
                            value &= sum_value & !mask;
                        }
                    }
                    av >>= 1;
                    am >>= 1;
                    bv <<= 1;
                    bm <<= 1;
                }
                let mut r = Self::bits(value, mask);
                if let Some((lo, hi)) =
                    a.lo.checked_mul(b.lo).zip(a.hi.checked_mul(b.hi))
                {
                    r.lo = lo;
                    r.hi = hi;
                }
                if let Some((lo, hi)) =
                    a.lo32.checked_mul(b.lo32).zip(a.hi32.checked_mul(b.hi32))
                {
                    r.lo32 = lo;
                    r.hi32 = hi;
                }
                let signed = [
                    a.slo.checked_mul(b.slo),
                    a.slo.checked_mul(b.shi),
                    a.shi.checked_mul(b.slo),
                    a.shi.checked_mul(b.shi),
                ];
                if signed.iter().all(Option::is_some) {
                    r.slo = signed.iter().flatten().copied().min().unwrap();
                    r.shi = signed.iter().flatten().copied().max().unwrap();
                }
                let signed32 = [
                    a.slo32.checked_mul(b.slo32),
                    a.slo32.checked_mul(b.shi32),
                    a.shi32.checked_mul(b.slo32),
                    a.shi32.checked_mul(b.shi32),
                ];
                if signed32.iter().all(Option::is_some) {
                    r.slo32 = signed32.iter().flatten().copied().min().unwrap();
                    r.shi32 = signed32.iter().flatten().copied().max().unwrap();
                }
                r
            }
            0x30 if i.off == 0 && b.exact().is_some() => {
                if b.value == 0 {
                    Self::constant(0)
                } else {
                    Self {
                        lo: a.lo / b.value,
                        hi: a.hi / b.value,
                        ..Self::unknown()
                    }
                }
            }
            0x90 if i.off == 0 && b.exact().is_some() => {
                if b.value == 0 || a.hi < b.value {
                    a
                } else {
                    Self {
                        hi: a.hi.min(b.value - 1),
                        ..Self::unknown()
                    }
                }
            }
            0x30 | 0x90 if i.off == 1 && b.exact().is_some() => {
                let (lo, hi, divisor, minimum) = if wide {
                    (a.slo, a.shi, b.value as i64, i64::MIN)
                } else {
                    (
                        a.slo32 as i64,
                        a.shi32 as i64,
                        b.value as i32 as i64,
                        i32::MIN as i64,
                    )
                };
                if divisor == 0 {
                    if op == 0x30 { Self::constant(0) } else { a }
                } else {
                    let bounds = if op == 0x30 {
                        if lo == minimum && divisor == -1 {
                            if hi == minimum {
                                Some((minimum, minimum))
                            } else {
                                None
                            }
                        } else {
                            let left = lo / divisor;
                            let right = hi / divisor;
                            Some((left.min(right), left.max(right)))
                        }
                    } else {
                        let limit = (divisor.unsigned_abs() - 1) as i64;
                        if lo >= -limit && hi <= limit {
                            Some((lo, hi))
                        } else if lo >= 0 {
                            Some((0, hi.min(limit)))
                        } else if hi <= 0 {
                            Some((lo.max(-limit), 0))
                        } else {
                            Some((-limit, limit))
                        }
                    };
                    let mut r = Self::unknown();
                    if let Some((lo, hi)) = bounds {
                        if wide {
                            r.slo = lo;
                            r.shi = hi;
                        } else {
                            r.slo32 = lo as i32;
                            r.shi32 = hi as i32;
                        }
                    }
                    r
                }
            }
            0xd0 => Self::bits(
                super::arithmetic(a.value, 0, i),
                super::arithmetic(a.mask, 0, i),
            ),
            _ => Self::unknown(),
        };
        result = result.normalize().unwrap();
        if !wide && op != 0xd0 {
            result.narrow()
        } else {
            result
        }
    }

    pub fn branch(
        mut a: Self,
        mut b: Self,
        i: Instruction,
        taken: bool,
    ) -> Option<(Self, Self)> {
        let wide = i.code & 7 == 5;
        let bits = if wide { u64::MAX } else { u32::MAX as u64 };
        let mut op = i.code & 0xf0;
        if op == 0x40 {
            if !taken {
                if a.value & b.value & bits != 0 {
                    return None;
                }
                a.intersect_bits(0, !(b.value & bits))?;
                b.intersect_bits(0, !(a.value & bits))?;
            } else {
                let possible = (a.value | a.mask) & (b.value | b.mask) & bits;
                if possible == 0 {
                    return None;
                }
                if b.mask & bits == 0 {
                    if possible.is_power_of_two() {
                        a.intersect_bits(possible, !possible)?;
                    }
                    if wide {
                        a.lo = a.lo.max(1 << possible.trailing_zeros());
                    } else {
                        a.lo32 = a.lo32.max(1 << possible.trailing_zeros());
                    }
                }
            }
            return Some((a.normalize()?, b.normalize()?));
        }
        if !taken {
            op = match op {
                0x10 => 0x50,
                0x50 => 0x10,
                0x20 => 0xb0,
                0xb0 => 0x20,
                0x30 => 0xa0,
                0xa0 => 0x30,
                0x60 => 0xd0,
                0xd0 => 0x60,
                0x70 => 0xc0,
                0xc0 => 0x70,
                _ => return None,
            };
        }
        if op == 0x10 {
            let av = a.value;
            let am = a.mask;
            a.intersect_bits(b.value & bits, b.mask | !bits)?;
            b.intersect_bits(av & bits, am | !bits)?;
            if wide {
                a.lo = a.lo.max(b.lo);
                a.hi = a.hi.min(b.hi);
                b.lo = a.lo;
                b.hi = a.hi;
                a.slo = a.slo.max(b.slo);
                a.shi = a.shi.min(b.shi);
                b.slo = a.slo;
                b.shi = a.shi;
            }
            a.lo32 = a.lo32.max(b.lo32);
            a.hi32 = a.hi32.min(b.hi32);
            b.lo32 = a.lo32;
            b.hi32 = a.hi32;
            a.slo32 = a.slo32.max(b.slo32);
            a.shi32 = a.shi32.min(b.shi32);
            b.slo32 = a.slo32;
            b.shi32 = a.shi32;
        } else if op == 0x50 {
            if a.mask & bits == 0
                && b.mask & bits == 0
                && (a.value ^ b.value) & bits == 0
            {
                return None;
            }
            if b.mask & bits == 0 {
                a.exclude(b.value & bits, wide)?;
            }
            if a.mask & bits == 0 {
                b.exclude(a.value & bits, wide)?;
            }
        } else {
            let signed = matches!(op, 0x60 | 0x70 | 0xc0 | 0xd0);
            let reverse = matches!(op, 0x20 | 0x30 | 0x60 | 0x70);
            let strict = matches!(op, 0x20 | 0x60 | 0xa0 | 0xc0) as i128;
            if reverse {
                core::mem::swap(&mut a, &mut b);
            }
            let (alo, ahi) = a.bounds(wide, signed);
            let (blo, bhi) = b.bounds(wide, signed);
            a.set_bounds(wide, signed, alo, ahi.min(bhi - strict))?;
            b.set_bounds(wide, signed, blo.max(alo + strict), bhi)?;
            if reverse {
                core::mem::swap(&mut a, &mut b);
            }
        }
        Some((a.normalize()?, b.normalize()?))
    }

    fn exclude(&mut self, value: u64, wide: bool) -> Option<()> {
        // The interval domain retains excluded endpoints. Interior holes
        // remain inside the conservative interval represented by the state.
        if wide {
            if self.lo == value {
                self.lo = self.lo.checked_add(1)?;
            }
            if self.hi == value {
                self.hi = self.hi.checked_sub(1)?;
            }
            if self.slo == value as i64 {
                self.slo = self.slo.checked_add(1)?;
            }
            if self.shi == value as i64 {
                self.shi = self.shi.checked_sub(1)?;
            }
        } else {
            if self.lo32 == value as u32 {
                self.lo32 = self.lo32.checked_add(1)?;
            }
            if self.hi32 == value as u32 {
                self.hi32 = self.hi32.checked_sub(1)?;
            }
            if self.slo32 == value as i32 {
                self.slo32 = self.slo32.checked_add(1)?;
            }
            if self.shi32 == value as i32 {
                self.shi32 = self.shi32.checked_sub(1)?;
            }
        }
        Some(())
    }

    fn bounds(self, wide: bool, signed: bool) -> (i128, i128) {
        match (wide, signed) {
            (true, false) => (self.lo as i128, self.hi as i128),
            (true, true) => (self.slo as i128, self.shi as i128),
            (false, false) => (self.lo32 as i128, self.hi32 as i128),
            (false, true) => (self.slo32 as i128, self.shi32 as i128),
        }
    }

    fn set_bounds(
        &mut self,
        wide: bool,
        signed: bool,
        lo: i128,
        hi: i128,
    ) -> Option<()> {
        if lo > hi {
            return None;
        }
        match (wide, signed) {
            (true, false) => {
                self.lo = lo.try_into().ok()?;
                self.hi = hi.try_into().ok()?;
            }
            (true, true) => {
                self.slo = lo.try_into().ok()?;
                self.shi = hi.try_into().ok()?;
            }
            (false, false) => {
                self.lo32 = lo.try_into().ok()?;
                self.hi32 = hi.try_into().ok()?;
            }
            (false, true) => {
                self.slo32 = lo.try_into().ok()?;
                self.shi32 = hi.try_into().ok()?;
            }
        }
        Some(())
    }
}
