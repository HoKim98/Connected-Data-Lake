use super::{
    ErrorKind, FixedMemory, Instruction, PortableHost, Result, secondary_index,
    state::{Machine, address, failure},
};

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Performs the shift group.
    ///
    /// The shift amount comes from a register *name* rather than a register's
    /// contents -- `src2` is used directly as the count. That is the encoding's
    /// doing: these opcodes carry the amount in the operand byte, and reading
    /// the register there would shift by whatever the guest last stored in
    /// it.
    ///
    /// `wrapping_shl`/`wrapping_shr` rather than a checked shift because the
    /// encoding admits counts up to the operand byte's range and the guest's
    /// semantics for an over-wide shift are the masked ones, not a trap.
    pub(super) fn arithmetic(
        &mut self,
        opcode: u32,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let [dst, src1, src2, src3, ..] = instruction.regs;
        let a32 = self.get32(src1);
        let a64 = self.get64(src1);
        match opcode {
            108 => self.set32(dst, a32.wrapping_shl(u32::from(src2))),
            109 => self
                .set32(dst, (a32 as i32).wrapping_shr(u32::from(src2)) as u32),
            110 => self.set32(dst, a32.wrapping_shr(u32::from(src2))),
            111 => self.set64(dst, a64.wrapping_shl(u32::from(src2))),
            112 => self
                .set64(dst, (a64 as i64).wrapping_shr(u32::from(src2)) as u64),
            113 => self.set64(dst, a64.wrapping_shr(u32::from(src2))),
            _ => {}
        }
        if (108..=113).contains(&opcode) {
            return Ok(());
        }
        let b32 = self.get32(src2);
        let b64 = self.get64(src2);
        match opcode {
            72 => self.set32(dst, a32.wrapping_add(b32)),
            73 => {
                self.set32(dst, a32.wrapping_add(instruction.immediate as u32))
            }
            74 => self.set32(dst, a32.wrapping_add(instruction.aux)),
            75 => self.set64(dst, a64.wrapping_add(b64)),
            76 => {
                self.set64(dst, a64.wrapping_add(instruction.immediate as u64))
            }
            77 => self.set64(dst, a64.wrapping_add(u64::from(instruction.aux))),
            78 => self.set32(
                dst,
                a32.wrapping_mul(b32).wrapping_add(self.get32(src3)),
            ),
            79 => self.set64(
                dst,
                a64.wrapping_mul(b64).wrapping_add(self.get64(src3)),
            ),
            80 => self.set32(dst, a32.wrapping_sub(b32)),
            81 => {
                self.set32(dst, a32.wrapping_sub(instruction.immediate as u32))
            }
            82 => self.set32(dst, a32.wrapping_sub(instruction.aux)),
            83 => self.set64(dst, a64.wrapping_sub(b64)),
            84 => {
                self.set64(dst, a64.wrapping_sub(instruction.immediate as u64))
            }
            85 => self.set64(dst, a64.wrapping_sub(u64::from(instruction.aux))),
            86 => self.set32(dst, a32.wrapping_mul(b32)),
            87 => self.set32(
                dst,
                (a32 as i32).wrapping_mul(instruction.immediate as i32) as u32,
            ),
            88 => self.set32(
                dst,
                (a32 as i32).wrapping_mul(instruction.aux as i32) as u32,
            ),
            89 => self.set64(dst, a64.wrapping_mul(b64)),
            90 => self.set64(
                dst,
                (a64 as i64).wrapping_mul(instruction.immediate) as u64,
            ),
            91 => self.set64(
                dst,
                (a64 as i64).wrapping_mul(i64::from(instruction.aux as i32))
                    as u64,
            ),
            92 => self.set32(dst, self.get32(src1).trailing_zeros()),
            93 => self.set64(dst, u64::from(self.get64(src1).trailing_zeros())),
            94 => self.set32(dst, self.get32(src1).leading_zeros()),
            95 => self.set64(dst, u64::from(self.get64(src1).leading_zeros())),
            96 => self.set32(dst, self.get32(src1).count_ones()),
            97 => self.set64(dst, u64::from(self.get64(src1).count_ones())),
            98 => self.set32(dst, a32.rotate_left(b32)),
            99 => self.set64(dst, a64.rotate_left(b32)),
            100 => self.set32(dst, a32.rotate_right(b32)),
            101 => self.set64(dst, a64.rotate_right(b32)),
            102 => self.set32(dst, a32.wrapping_shl(b32)),
            103 => self.set32(dst, (a32 as i32).wrapping_shr(b32) as u32),
            104 => self.set32(dst, a32.wrapping_shr(b32)),
            105 => self.set64(dst, a64.wrapping_shl(b32)),
            106 => self.set64(dst, (a64 as i64).wrapping_shr(b32) as u64),
            107 => self.set64(dst, a64.wrapping_shr(b32)),
            114 => {
                self.set32(dst, (self.get32(src1) as i32).wrapping_neg() as u32)
            }
            115 => {
                self.set64(dst, (self.get64(src1) as i64).wrapping_neg() as u64)
            }
            116 => self.set32(dst, u32::from(a64 == b64)),
            117 => self.set32(dst, u32::from(a64 != b64)),
            118 => self.set32(dst, u32::from((a64 as i64) < (b64 as i64))),
            119 => self.set32(dst, u32::from((a64 as i64) <= (b64 as i64))),
            120 => self.set32(dst, u32::from(a64 < b64)),
            121 => self.set32(dst, u32::from(a64 <= b64)),
            122 => self.set32(dst, u32::from(a32 == b32)),
            123 => self.set32(dst, u32::from(a32 != b32)),
            124 => self.set32(dst, u32::from((a32 as i32) < (b32 as i32))),
            125 => self.set32(dst, u32::from((a32 as i32) <= (b32 as i32))),
            126 => self.set32(dst, u32::from(a32 < b32)),
            127 => self.set32(dst, u32::from(a32 <= b32)),
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                ));
            }
        }
        Ok(())
    }

    /// Performs the integer arithmetic group.
    ///
    /// Both widths of both source registers are read before the dispatch rather
    /// than inside each arm. The reads are from an array already in cache, and
    /// hoisting them keeps every arm a single expression -- which is what makes
    /// a missing arm visible as a shape difference rather than as a subtle
    /// one.
    pub(super) fn integer(
        &mut self,
        opcode: u32,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let [dst, src1, src2, src3, ..] = instruction.regs;
        let a32 = self.get32(src1);
        let b32 = self.get32(src2);
        let a64 = self.get64(src1);
        let b64 = self.get64(src2);
        match opcode {
            182 => self.set32(
                dst,
                checked_div_i32(
                    a32 as i32,
                    b32 as i32,
                    function,
                    instruction.pc,
                )? as u32,
            ),
            183 => self.set64(
                dst,
                checked_div_i64(
                    a64 as i64,
                    b64 as i64,
                    function,
                    instruction.pc,
                )? as u64,
            ),
            184 => self.set32(
                dst,
                a32.checked_div(b32).ok_or_else(|| {
                    failure(ErrorKind::DivisionByZero, function, instruction.pc)
                })?,
            ),
            185 => self.set64(
                dst,
                a64.checked_div(b64).ok_or_else(|| {
                    failure(ErrorKind::DivisionByZero, function, instruction.pc)
                })?,
            ),
            186 => self.set32(
                dst,
                checked_rem_i32(
                    a32 as i32,
                    b32 as i32,
                    function,
                    instruction.pc,
                )? as u32,
            ),
            187 => self.set64(
                dst,
                checked_rem_i64(
                    a64 as i64,
                    b64 as i64,
                    function,
                    instruction.pc,
                )? as u64,
            ),
            188 => self.set32(
                dst,
                a32.checked_rem(b32).ok_or_else(|| {
                    failure(ErrorKind::DivisionByZero, function, instruction.pc)
                })?,
            ),
            189 => self.set64(
                dst,
                a64.checked_rem(b64).ok_or_else(|| {
                    failure(ErrorKind::DivisionByZero, function, instruction.pc)
                })?,
            ),
            190 => self.set32(dst, a32 & b32),
            191 => self.set32(dst, a32 & instruction.immediate as i32 as u32),
            192 => self.set32(dst, a32 & instruction.aux),
            193 => self.set64(dst, a64 & b64),
            194 => self.set64(dst, a64 & instruction.immediate as u64),
            195 => {
                self.set64(dst, a64 & i64::from(instruction.aux as i32) as u64)
            }
            196 => self.set32(dst, a32 | b32),
            197 => self.set32(dst, a32 | instruction.immediate as i32 as u32),
            198 => self.set32(dst, a32 | instruction.aux),
            199 => self.set64(dst, a64 | b64),
            200 => self.set64(dst, a64 | instruction.immediate as u64),
            201 => {
                self.set64(dst, a64 | i64::from(instruction.aux as i32) as u64)
            }
            202 => self.set32(dst, a32 ^ b32),
            203 => self.set32(dst, a32 ^ instruction.immediate as i32 as u32),
            204 => self.set32(dst, a32 ^ instruction.aux),
            205 => self.set64(dst, a64 ^ b64),
            206 => self.set64(dst, a64 ^ instruction.immediate as u64),
            207 => {
                self.set64(dst, a64 ^ i64::from(instruction.aux as i32) as u64)
            }
            208 => self.set32(dst, !self.get32(src1)),
            209 => self.set64(dst, !self.get64(src1)),
            210 => self.set32(dst, a32.min(b32)),
            211 => self.set32(dst, (a32 as i32).min(b32 as i32) as u32),
            212 => self.set32(dst, a32.max(b32)),
            213 => self.set32(dst, (a32 as i32).max(b32 as i32) as u32),
            214 => self.set64(dst, a64.min(b64)),
            215 => self.set64(dst, (a64 as i64).min(b64 as i64) as u64),
            216 => self.set64(dst, a64.max(b64)),
            217 => self.set64(dst, (a64 as i64).max(b64 as i64) as u64),
            218 => {
                let value = if self.get32(src1) != 0 {
                    self.get32(src2)
                } else {
                    self.get32(src3)
                };
                self.set32(dst, value);
            }
            219 => {
                let value = if self.get32(src1) != 0 {
                    self.get64(src2)
                } else {
                    self.get64(src3)
                };
                self.set64(dst, value);
            }
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                ));
            }
        }
        Ok(())
    }

    /// Performs everything outside the primary opcode table.
    ///
    /// Atomics are split off first, by operand layout rather than by opcode
    /// range, because an atomic's operands are laid out differently and
    /// reading them as an ordinary instruction would take the wrong fields
    /// -- the layout is the fact that decides, and it comes from the format
    /// rather than from a range check written here.
    ///
    /// The two high-half multiplies widen both operands before multiplying,
    /// and the widened product of two 64-bit values is always inside the
    /// 128-bit type, so the multiplication wraps in spelling only.
    pub(super) fn extended(
        &mut self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        if instruction.opcode.operand_layout()
            == ::polyasm_format::executable::OperandLayout::Atomic
        {
            return self.atomic(instruction, function);
        }
        let operation =
            secondary_index(instruction.opcode).ok_or_else(|| {
                failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                )
            })?;
        match operation {
            0 => {
                return Err(failure(ErrorKind::Trap, function, instruction.pc));
            }
            1 => self.host_call(instruction, function)?,
            2 => self.set64(
                instruction.regs[0],
                u64::from(address(instruction, function)?),
            ),
            3 => self.set64(instruction.regs[0], self.fp),
            4 => self.set64(instruction.regs[0], u64::from(self.lr)),
            5 => self.set32(
                instruction.regs[0],
                self.get32(instruction.regs[1]).swap_bytes(),
            ),
            6 => self.set64(
                instruction.regs[0],
                self.get64(instruction.regs[1]).swap_bytes(),
            ),
            7 => {
                let value = self
                    .get32(instruction.regs[1])
                    .checked_add(self.get32(instruction.regs[2]))
                    .ok_or_else(|| {
                        failure(
                            ErrorKind::NumericOverflow,
                            function,
                            instruction.pc,
                        )
                    })?;
                self.set32(instruction.regs[0], value);
            }
            8 => {
                let value = self
                    .get64(instruction.regs[1])
                    .checked_add(self.get64(instruction.regs[2]))
                    .ok_or_else(|| {
                        failure(
                            ErrorKind::NumericOverflow,
                            function,
                            instruction.pc,
                        )
                    })?;
                self.set64(instruction.regs[0], value);
            }
            9 => {
                let value = (i128::from(
                    self.get64(instruction.regs[1]) as i64,
                )
                .wrapping_mul(i128::from(
                    self.get64(instruction.regs[2]) as i64,
                )) >> 64) as i64;
                self.set64(instruction.regs[0], value as u64);
            }
            10 => {
                let value = (u128::from(self.get64(instruction.regs[1]))
                    .wrapping_mul(u128::from(
                        self.get64(instruction.regs[2]),
                    ))
                    >> 64) as u64;
                self.set64(instruction.regs[0], value);
            }
            11 => self.set32(
                instruction.regs[0],
                if self.get32(instruction.regs[1]) == 0 {
                    0
                } else {
                    u32::MAX
                },
            ),
            12 => self.set64(
                instruction.regs[0],
                if self.get64(instruction.regs[1]) == 0 {
                    0
                } else {
                    u64::MAX
                },
            ),
            13..=35 => self.extended_o32(operation, instruction, function)?,
            42
            | 44..=89
            | 91
            | 93
            | 95..=97
            | 100
            | 103
            | 106..=107
            | 110
            | 112..=116
            | 118..=123
            | 126..=128 => self.float(operation, instruction, function)?,
            306 => {
                let [dst_lo, dst_hi, lhs_lo, lhs_hi, rhs_lo, rhs_hi] =
                    instruction.regs;
                let lhs = self.get128(lhs_lo, lhs_hi);
                let rhs = self.get128(rhs_lo, rhs_hi);
                self.set128(dst_lo, dst_hi, lhs.wrapping_add(rhs));
            }
            307 => {
                let [dst_lo, dst_hi, lhs_lo, lhs_hi, rhs_lo, rhs_hi] =
                    instruction.regs;
                let lhs = self.get128(lhs_lo, lhs_hi);
                let rhs = self.get128(rhs_lo, rhs_hi);
                self.set128(dst_lo, dst_hi, lhs.wrapping_sub(rhs));
            }
            308 => {
                let [dst_lo, dst_hi, lhs, rhs, ..] = instruction.regs;
                let lhs = i128::from(self.get64(lhs) as i64);
                let rhs = i128::from(self.get64(rhs) as i64);
                self.set128(dst_lo, dst_hi, lhs.wrapping_mul(rhs) as u128);
            }
            309 => {
                let [dst_lo, dst_hi, lhs, rhs, ..] = instruction.regs;
                let lhs = u128::from(self.get64(lhs));
                let rhs = u128::from(self.get64(rhs));
                self.set128(dst_lo, dst_hi, lhs.wrapping_mul(rhs));
            }
            _ => {
                return Err(failure(
                    ErrorKind::UnsupportedInstruction,
                    function,
                    instruction.pc,
                ));
            }
        }
        Ok(())
    }
}

/// Signed 32-bit division, distinguishing the two ways it can fail.
///
/// `checked_div` answers `None` for both a zero divisor and `i32::MIN / -1`,
/// whose true quotient has no representation. They are different guest
/// mistakes, so the kind is chosen by re-testing the divisor rather than
/// reporting one error for both.
fn checked_div_i32(a: i32, b: i32, function: u32, pc: u32) -> Result<i32> {
    a.checked_div(b).ok_or_else(|| {
        failure(
            if b == 0 {
                ErrorKind::DivisionByZero
            } else {
                ErrorKind::NumericOverflow
            },
            function,
            pc,
        )
    })
}

/// Signed 64-bit division, splitting the same two failures the same way.
fn checked_div_i64(a: i64, b: i64, function: u32, pc: u32) -> Result<i64> {
    a.checked_div(b).ok_or_else(|| {
        failure(
            if b == 0 {
                ErrorKind::DivisionByZero
            } else {
                ErrorKind::NumericOverflow
            },
            function,
            pc,
        )
    })
}

/// Signed 32-bit remainder, answering zero for `i32::MIN % -1`.
///
/// That case is special-cased ahead of `checked_rem` because the remainder is
/// mathematically zero and representable, even though the corresponding
/// division overflows -- `checked_rem` refuses it anyway. Returning zero is
/// what the guest's semantics call for; only division may fail here, which is
/// why the remaining error is `DivisionByZero` alone.
fn checked_rem_i32(a: i32, b: i32, function: u32, pc: u32) -> Result<i32> {
    if a == i32::MIN && b == -1 {
        return Ok(0);
    }
    a.checked_rem(b)
        .ok_or_else(|| failure(ErrorKind::DivisionByZero, function, pc))
}

/// Signed 64-bit remainder, with the same `i64::MIN % -1` answer and for the
/// same reason.
fn checked_rem_i64(a: i64, b: i64, function: u32, pc: u32) -> Result<i64> {
    if a == i64::MIN && b == -1 {
        return Ok(0);
    }
    a.checked_rem(b)
        .ok_or_else(|| failure(ErrorKind::DivisionByZero, function, pc))
}
