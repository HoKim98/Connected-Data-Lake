//! Native eight-lane integer logic, saturation and clipping.
use super::{arithmetic::IntegerScalar, task, vector};
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    And(u32),
    Or(u32),
    Xor(u32),
    LeftShift(u8),
    LogicalRightShift(u8),
    ArithmeticRightShift(u8),
    SaturatingLeftShift(u8),
    FxpLeftShift(u8),
    FxpLogicalRightShift(u8),
    FxpArithmeticRightShift(u8),
    RoundedArithmeticRightShift(u8),
    Add(i32),
    Multiply(i32),
    /// Q31 product rounded by `((product >> 30) + 1) >> 1`.
    /// MIN times MIN saturates to MAX.
    FixedPointMultiply(i32),
    ClipAdd(i32),
    ClipSaturatingAdd(i32),
    SaturatingAdd(i32),
    Subtract(i32),
    SaturatingSubtract(i32),
    Minimum(i32),
    Maximum(i32),
}

/// Transform eight i32 bit patterns. Shift counts must be smaller than 32.
/// DMA windows have the same ownership and non-aliasing contract as `task`.
pub fn task_8(
    source: u64,
    destination: u64,
    op: Operation,
) -> Result<[u8; 2816]> {
    use Operation::*;
    if matches!(op, LeftShift(v) | LogicalRightShift(v) | ArithmeticRightShift(v) | SaturatingLeftShift(v) | FxpLeftShift(v) | FxpLogicalRightShift(v) | FxpArithmeticRightShift(v) | RoundedArithmeticRightShift(v) if v >= 32)
    {
        return Err(Error::Invalid("integer shift outside 0..32"));
    }
    let (cluster, offset, route, mode, immediate): (
        usize,
        usize,
        u64,
        u64,
        u32,
    ) = match op {
        And(v) => (0x20, 0x28, 0x100006, 1, v),
        Or(v) => (0x20, 0x40, 0x200060, 1, v),
        Xor(v) => (0x20, 0x58, 0x300600, 1, v),
        LeftShift(v) => (0x20, 0x70, 0x406000, 1, u32::from(v)),
        LogicalRightShift(v) => (0x20, 0x88, 0x560000, 1, u32::from(v)),
        ArithmeticRightShift(v) => (0x20, 0x88, 0x560000, 2, u32::from(v)),
        SaturatingLeftShift(v) => (0xa0, 0xc0, 0x20050, 1, u32::from(v)),
        FxpLeftShift(v) => (0xa0, 0xc0, 0x20050, 2, u32::from(v)),
        FxpLogicalRightShift(v) => (0xa0, 0xf0, 0x45000, 3, u32::from(v)),
        FxpArithmeticRightShift(v) => (0xa0, 0xf0, 0x45000, 2, u32::from(v)),
        RoundedArithmeticRightShift(v) => (0xa0, 0xf0, 0x45000, 1, u32::from(v)),
        Add(v) => (0xa0, 0xa8, 0x10005, 1, v.cast_unsigned()),
        Multiply(v) => (0xa0, 0xd8, 0x30500, 2, v.cast_unsigned()),
        FixedPointMultiply(v) => (0xa0, 0xd8, 0x30500, 1, v.cast_unsigned()),
        ClipAdd(v) => (0x1c8, 0x1d0, 0x1004, 1, v.cast_unsigned()),
        ClipSaturatingAdd(v) => (0x1c8, 0x1d0, 0x1004, 2, v.cast_unsigned()),
        SaturatingAdd(v) => (0xa0, 0xa8, 0x10005, 2, v.cast_unsigned()),
        Subtract(v) => (0xa0, 0xa8, 0x10005, 3, v.cast_unsigned()),
        SaturatingSubtract(v) => (0xa0, 0xa8, 0x10005, 4, v.cast_unsigned()),
        Minimum(v) => (0x1c8, 0x200, 0x3400, 1, v.cast_unsigned()),
        Maximum(v) => (0x1c8, 0x1e8, 0x2040, 1, v.cast_unsigned()),
    };
    let mut code =
        task::integer_scalar_8(source, destination, IntegerScalar::Add(0))?;
    let mut arithmetic = vector::arithmetic_defaults();
    arithmetic[cluster..cluster + 8].copy_from_slice(&route.to_le_bytes());
    arithmetic[offset..offset + 8]
        .copy_from_slice(&(0xf0000100 | mode).to_le_bytes());
    arithmetic[offset + 8..offset + 12]
        .copy_from_slice(&immediate.to_le_bytes());
    code[1024 + 0x230..2344].copy_from_slice(&arithmetic);
    Ok(code)
}
