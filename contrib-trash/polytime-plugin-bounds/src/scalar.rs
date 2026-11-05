use ::wasm_direct_core::primitive::SplitPrimitive;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Number {
    value: u64,
    mask: u64,
    lo: u64,
    hi: u64,
    low: u32,
    high: u32,
}

#[derive(Copy, Clone)]
pub(super) enum Arithmetic {
    Add,
    Subtract,
    Multiply,
    And,
    Or,
    Xor,
    Left,
    Right,
    SignedRight,
}

#[derive(Copy, Clone)]
pub(super) enum Relation {
    Equal,
    Different,
    Less,
    LessEqual,
    SignedLess,
    SignedLessEqual,
}

impl Number {
    pub const fn unknown() -> Self {
        Self {
            value: 0,
            mask: u64::MAX,
            lo: 0,
            hi: u64::MAX,
            low: 0,
            high: u32::MAX,
        }
    }

    pub fn constant(value: u64) -> Self {
        Self {
            value,
            mask: 0,
            lo: value,
            hi: value,
            low: value.low_half(),
            high: value.low_half(),
        }
    }

    pub fn unsigned(self) -> (u64, u64) {
        (self.lo, self.hi)
    }

    pub fn exact(self) -> Option<u64> {
        (self.mask == 0).then_some(self.value)
    }

    fn bits(value: u64, mask: u64) -> Self {
        Self {
            value: value & !mask,
            mask,
            ..Self::unknown()
        }
        .normalized()
        .unwrap_or_else(Self::unknown)
    }

    fn normalized(mut self) -> Option<Self> {
        for _ in 0..4 {
            let previous = self;
            self.lo = self.lo.max(self.value);
            self.hi = self.hi.min(self.value | self.mask);
            self.low = self.low.max(self.value.low_half());
            self.high = self.high.min((self.value | self.mask).low_half());
            if self.lo >> 32 == self.hi >> 32 {
                self.low = self.low.max(self.lo.low_half());
                self.high = self.high.min(self.hi.low_half());
                self.lo =
                    (self.lo & !u64::from(u32::MAX)) | u64::from(self.low);
                self.hi =
                    (self.hi & !u64::from(u32::MAX)) | u64::from(self.high);
            }
            if self.lo > self.hi || self.low > self.high {
                return None;
            }
            for (lo, hi, high_bits) in [
                (self.lo, self.hi, 0),
                (
                    u64::from(self.low),
                    u64::from(self.high),
                    !u64::from(u32::MAX),
                ),
            ] {
                let width = 64 - (lo ^ hi).leading_zeros();
                let mask = if width == 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                } | high_bits;
                let value = lo & !mask;
                if (self.value ^ value) & !(self.mask | mask) != 0 {
                    return None;
                }
                self.mask &= mask;
                self.value = (self.value | value) & !self.mask;
            }
            if self == previous {
                break;
            }
        }
        Some(self)
    }

    pub fn narrow(self) -> Self {
        Self {
            value: u64::from(self.value.low_half()),
            mask: u64::from(self.mask.low_half()),
            lo: u64::from(self.low),
            hi: u64::from(self.high),
            low: self.low,
            high: self.high,
        }
    }

    pub fn joined(self, other: Self) -> Self {
        let mask = self.mask | other.mask | (self.value ^ other.value);
        Self {
            value: self.value & !mask,
            mask,
            lo: self.lo.min(other.lo),
            hi: self.hi.max(other.hi),
            low: self.low.min(other.low),
            high: self.high.max(other.high),
        }
    }

    pub fn loaded(bytes: u8, signed: bool) -> Self {
        if bytes >= 8 {
            return Self::unknown();
        }
        let bits = u32::from(bytes) * 8;
        if signed {
            if bytes < 4 {
                return Self::bits(0, u64::from(u32::MAX));
            }
            return Self::unknown();
        }
        Self::bits(0, (1u64 << bits) - 1)
    }

    pub fn arithmetic(
        self,
        rhs: Self,
        width: u32,
        operation: Arithmetic,
    ) -> Self {
        let a = if width == 32 { self.narrow() } else { self };
        let b = if width == 32 { rhs.narrow() } else { rhs };
        let result = if let (Some(left), Some(right)) = (a.exact(), b.exact()) {
            let shift = right.low_half() & (width - 1);
            Self::constant(match operation {
                Arithmetic::Add => left.wrapping_add(right),
                Arithmetic::Subtract => left.wrapping_sub(right),
                Arithmetic::Multiply => left.wrapping_mul(right),
                Arithmetic::And => left & right,
                Arithmetic::Or => left | right,
                Arithmetic::Xor => left ^ right,
                Arithmetic::Left => left << shift,
                Arithmetic::Right => left >> shift,
                Arithmetic::SignedRight if width == 32 => u64::from(
                    (left.low_half().cast_signed() >> shift).cast_unsigned(),
                ),
                Arithmetic::SignedRight => {
                    (left.cast_signed() >> shift).cast_unsigned()
                }
            })
        } else {
            match operation {
                Arithmetic::And => {
                    let value = a.value & b.value;
                    Self::bits(
                        value,
                        (a.value | a.mask) & (b.value | b.mask) & !value,
                    )
                }
                Arithmetic::Or => {
                    let value = a.value | b.value;
                    Self::bits(value, (a.mask | b.mask) & !value)
                }
                Arithmetic::Xor => {
                    Self::bits(a.value ^ b.value, a.mask | b.mask)
                }
                Arithmetic::Add | Arithmetic::Subtract => {
                    let addition = matches!(operation, Arithmetic::Add);
                    let value = if addition {
                        a.value.wrapping_add(b.value)
                    } else {
                        a.value.wrapping_sub(b.value)
                    };
                    let mask = if addition {
                        (a.mask.wrapping_add(b.mask).wrapping_add(value)
                            ^ value)
                            | a.mask
                            | b.mask
                    } else {
                        (value.wrapping_add(a.mask)
                            ^ value.wrapping_sub(b.mask))
                            | a.mask
                            | b.mask
                    };
                    let mut result = Self::bits(value, mask);
                    let range = if addition {
                        a.lo.checked_add(b.lo).zip(a.hi.checked_add(b.hi))
                    } else {
                        a.lo.checked_sub(b.hi).zip(a.hi.checked_sub(b.lo))
                    };
                    if let Some((lo, hi)) = range {
                        result.lo = result.lo.max(lo);
                        result.hi = result.hi.min(hi);
                    }
                    result.normalized().unwrap_or_else(Self::unknown)
                }
                Arithmetic::Left | Arithmetic::Right if b.exact().is_some() => {
                    let shift = b.value.low_half() & (width - 1);
                    if matches!(operation, Arithmetic::Left) {
                        Self::bits(a.value << shift, a.mask << shift)
                    } else {
                        let mut result =
                            Self::bits(a.value >> shift, a.mask >> shift);
                        result.lo = a.lo >> shift;
                        result.hi = a.hi >> shift;
                        result.normalized().unwrap_or_else(Self::unknown)
                    }
                }
                Arithmetic::Multiply
                | Arithmetic::SignedRight
                | Arithmetic::Left
                | Arithmetic::Right => Self::unknown(),
            }
        };
        if width == 32 { result.narrow() } else { result }
    }

    fn constrained(mut self, lo: u64, hi: u64, width: u32) -> Option<Self> {
        if width == 32 {
            self.low = self.low.max(u32::try_from(lo).ok()?);
            self.high = self.high.min(u32::try_from(hi).ok()?);
        } else {
            self.lo = self.lo.max(lo);
            self.hi = self.hi.min(hi);
        }
        self.normalized()
    }

    fn signed_bounds(self, width: u32) -> (i64, i64) {
        let (lo, hi, minimum, maximum) = if width == 32 {
            (
                i64::from(self.low.cast_signed()),
                i64::from(self.high.cast_signed()),
                i64::from(i32::MIN),
                i64::from(i32::MAX),
            )
        } else {
            (
                self.lo.cast_signed(),
                self.hi.cast_signed(),
                i64::MIN,
                i64::MAX,
            )
        };
        if lo <= hi {
            (lo, hi)
        } else {
            (minimum, maximum)
        }
    }

    fn signed_constrained(self, lo: i64, hi: i64, width: u32) -> Option<Self> {
        if lo > hi {
            return None;
        }
        if lo >= 0 || hi < 0 {
            let bits = if width == 32 {
                u64::from(u32::MAX)
            } else {
                u64::MAX
            };
            self.constrained(
                lo.cast_unsigned() & bits,
                hi.cast_unsigned() & bits,
                width,
            )
        } else {
            Some(self)
        }
    }

    pub fn branch(
        mut a: Self,
        mut b: Self,
        width: u32,
        relation: Relation,
        taken: bool,
    ) -> Option<(Self, Self)> {
        let bits = if width == 32 {
            u64::from(u32::MAX)
        } else {
            u64::MAX
        };
        let (mut al, mut ah) = if width == 32 {
            (u64::from(a.low), u64::from(a.high))
        } else {
            (a.lo, a.hi)
        };
        let (mut bl, mut bh) = if width == 32 {
            (u64::from(b.low), u64::from(b.high))
        } else {
            (b.lo, b.hi)
        };
        if matches!(relation, Relation::Equal | Relation::Different) {
            let equal = taken == matches!(relation, Relation::Equal);
            if equal {
                if (a.value ^ b.value) & !(a.mask | b.mask) & bits != 0 {
                    return None;
                }
                let av = a.value;
                let am = a.mask;
                a.mask &= b.mask | !bits;
                a.value = (a.value | (b.value & bits)) & !a.mask;
                b.mask &= am | !bits;
                b.value = (b.value | (av & bits)) & !b.mask;
                al = al.max(bl);
                ah = ah.min(bh);
                bl = al;
                bh = ah;
            } else {
                if ah == al && bh == bl && al == bl {
                    return None;
                }
                if bl == bh {
                    if al == bl {
                        al = al.checked_add(1)?;
                    }
                    if ah == bl {
                        ah = ah.checked_sub(1)?;
                    }
                }
                if al == ah {
                    if bl == al {
                        bl = bl.checked_add(1)?;
                    }
                    if bh == al {
                        bh = bh.checked_sub(1)?;
                    }
                }
            }
        } else if matches!(
            relation,
            Relation::SignedLess | Relation::SignedLessEqual
        ) {
            let (al, ah) = a.signed_bounds(width);
            let (bl, bh) = b.signed_bounds(width);
            let strict = matches!(relation, Relation::SignedLess);
            return if taken {
                let high = if strict { bh.checked_sub(1)? } else { bh };
                let low = if strict { al.checked_add(1)? } else { al };
                Some((
                    a.signed_constrained(al, ah.min(high), width)?,
                    b.signed_constrained(bl.max(low), bh, width)?,
                ))
            } else {
                let low = if strict { bl } else { bl.checked_add(1)? };
                let high = if strict { ah } else { ah.checked_sub(1)? };
                Some((
                    a.signed_constrained(al.max(low), ah, width)?,
                    b.signed_constrained(bl, bh.min(high), width)?,
                ))
            };
        } else {
            let strict = matches!(relation, Relation::Less);
            if taken {
                ah = ah.min(if strict { bh.checked_sub(1)? } else { bh });
                bl = bl.max(if strict { al.checked_add(1)? } else { al });
            } else {
                al = al.max(if strict { bl } else { bl.checked_add(1)? });
                bh = bh.min(if strict { ah } else { ah.checked_sub(1)? });
            }
        }
        Some((a.constrained(al, ah, width)?, b.constrained(bl, bh, width)?))
    }
}
