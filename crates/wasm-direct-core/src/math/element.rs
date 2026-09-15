//! Explicit runtime element types. Missing values are `Option<Value>`.

/// A runtime numeric dtype. Arithmetic never silently coerces variants.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    F32(f32),
    F64(f64),
    I64(i64),
    U64(u64),
}

impl Value {
    /// Returns `None` on dtype mismatch or integer overflow.
    #[inline]
    pub fn checked_add(self, right: Self) -> Option<Self> {
        match (self, right) {
            (Self::F32(a), Self::F32(b)) => Some(Self::F32(a + b)),
            (Self::F64(a), Self::F64(b)) => Some(Self::F64(a + b)),
            (Self::I64(a), Self::I64(b)) => a.checked_add(b).map(Self::I64),
            (Self::U64(a), Self::U64(b)) => a.checked_add(b).map(Self::U64),
            _ => None,
        }
    }

    /// Returns `None` on dtype mismatch or integer overflow.
    #[inline]
    pub fn checked_mul(self, right: Self) -> Option<Self> {
        match (self, right) {
            (Self::F32(a), Self::F32(b)) => Some(Self::F32(a * b)),
            (Self::F64(a), Self::F64(b)) => Some(Self::F64(a * b)),
            (Self::I64(a), Self::I64(b)) => a.checked_mul(b).map(Self::I64),
            (Self::U64(a), Self::U64(b)) => a.checked_mul(b).map(Self::U64),
            _ => None,
        }
    }
}
