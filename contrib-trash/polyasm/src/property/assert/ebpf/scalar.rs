use core::{convert::identity, polyasm::ebpf::execute_with};

use super::*;

/// `progs/verifier_regalloc.c:26` to `:362`, the register allocation
/// programs over the 48-byte map value (`struct test_val`): a random `r0`
/// and its copy `r2` (or `r4`, `r8`, `r9`, the frame slot `r10 - 8`, the
/// callee's `r1` and `r2`) each bounded on one copy, move the value pointer
/// by both copies before an 8-byte load (1 byte for `regalloc_negative`).
/// The bounds `s> 20`, `s> 12` (three copies) keep the load inside the
/// value; `s> 24`, `s> 22` and `s> 48` let it reach offsets 48, 44 and 48.
/// `regalloc_spill_jeq` spills the maybe-null value pointer and loads
/// through its fill past a null check. `__success` (`regalloc_basic`,
/// `regalloc_src_reg_mark`, `regalloc_and_spill`, `regalloc_three_regs`,
/// `regalloc_after_call`, `regalloc_in_callee`, `regalloc_spill_jeq`) and
/// `__failure` with `__msg("invalid access to map value, value_size=48
/// off=48 size=1")`, `__msg("... off=44 size=8")` and `__msg("... off=48
/// size=8")` (`regalloc_negative`, `regalloc_src_reg_negative`,
/// `regalloc_and_spill_negative`): the kernel loads the first seven
/// programs and ends the load of the other three.
const _: () = {
    #[inline(never)]
    fn regalloc_basic(value: Option<&[u8; 48]>, random: u64) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r7 = value.as_ptr();
        let r0 = random;
        let r2 = r0;
        if r0.cast_signed() > 20 {
            return r0;
        }
        if r2.cast_signed() < 0 {
            return r0;
        }
        r7 = r7.wrapping_add(offset(r0));
        r7 = r7.wrapping_add(offset(r2));
        load64(r7, 0)
    }

    #[inline(never)]
    fn regalloc_negative(value: Option<&[u8; 48]>, random: u64) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r7 = value.as_ptr();
        let r0 = random;
        let r2 = r0;
        if r0.cast_signed() > 24 {
            return r0;
        }
        if r2.cast_signed() < 0 {
            return r0;
        }
        r7 = r7.wrapping_add(offset(r0));
        r7 = r7.wrapping_add(offset(r2));
        load8(r7, 0)
    }

    #[inline(never)]
    fn regalloc_src_reg_mark(value: Option<&[u8; 48]>, random: u64) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r7 = value.as_ptr();
        let r0 = random;
        let r2 = r0;
        if r0.cast_signed() > 20 {
            return r0;
        }
        let r3: u64 = 0;
        if r3.cast_signed() >= r2.cast_signed() {
            return r0;
        }
        r7 = r7.wrapping_add(offset(r0));
        r7 = r7.wrapping_add(offset(r2));
        load64(r7, 0)
    }

    #[inline(never)]
    fn regalloc_src_reg_negative(value: Option<&[u8; 48]>, random: u64) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r7 = value.as_ptr();
        let r0 = random;
        let r2 = r0;
        if r0.cast_signed() > 22 {
            return r0;
        }
        let r3: u64 = 0;
        if r3.cast_signed() >= r2.cast_signed() {
            return r0;
        }
        r7 = r7.wrapping_add(offset(r0));
        r7 = r7.wrapping_add(offset(r2));
        load64(r7, 0)
    }

    #[inline(never)]
    fn regalloc_and_spill(value: Option<&[u8; 48]>, random: u64) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r7 = value.as_ptr();
        let r0 = random;
        let r2 = r0;
        if r0.cast_signed() > 20 {
            return r0;
        }
        let slot = r2;
        let r0: u64 = 0;
        let _r2: u64 = 0;
        let r3 = slot;
        if r0.cast_signed() >= r3.cast_signed() {
            return r0;
        }
        r7 = r7.wrapping_add(offset(r3));
        load64(r7, 0)
    }

    #[inline(never)]
    fn regalloc_and_spill_negative(
        value: Option<&[u8; 48]>,
        random: u64,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r7 = value.as_ptr();
        let r0 = random;
        let r2 = r0;
        if r0.cast_signed() > 48 {
            return r0;
        }
        let slot = r2;
        let r0: u64 = 0;
        let _r2: u64 = 0;
        let r3 = slot;
        if r0.cast_signed() >= r3.cast_signed() {
            return r0;
        }
        r7 = r7.wrapping_add(offset(r3));
        load64(r7, 0)
    }

    #[inline(never)]
    fn regalloc_three_regs(value: Option<&[u8; 48]>, random: u64) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r7 = value.as_ptr();
        let r0 = random;
        let r2 = r0;
        let r4 = r2;
        if r0.cast_signed() > 12 {
            return r0;
        }
        if r2.cast_signed() < 0 {
            return r0;
        }
        r7 = r7.wrapping_add(offset(r0));
        r7 = r7.wrapping_add(offset(r2));
        r7 = r7.wrapping_add(offset(r4));
        load64(r7, 0)
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn regalloc_after_call__1() -> u64 {
        0
    }

    #[inline(never)]
    fn regalloc_after_call(value: Option<&[u8; 48]>, random: u64) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r7 = value.as_ptr();
        let r0 = random;
        let r8 = r0;
        let r9 = r0;
        let r0 = regalloc_after_call__1();
        if r8.cast_signed() > 20 {
            return r0;
        }
        if r9.cast_signed() < 0 {
            return r0;
        }
        r7 = r7.wrapping_add(offset(r8));
        r7 = r7.wrapping_add(offset(r9));
        load64(r7, 0)
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn regalloc_in_callee__1(r1: u64, r2: u64, r3: *const u8) -> u64 {
        if r1.cast_signed() > 20 {
            return 0;
        }
        if r2.cast_signed() < 0 {
            return 0;
        }
        let mut r3 = r3;
        r3 = r3.wrapping_add(offset(r1));
        r3 = r3.wrapping_add(offset(r2));
        load64(r3, 0)
    }

    #[inline(never)]
    fn regalloc_in_callee(value: Option<&[u8; 48]>, random: u64) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r7 = value.as_ptr();
        let r0 = random;
        let r1 = r0;
        let r2 = r0;
        let r3 = r7;
        regalloc_in_callee__1(r1, r2, r3)
    }

    #[inline(never)]
    fn regalloc_spill_jeq(value: Option<&[u8; 48]>, random: u64) -> u64 {
        let _key: u64 = 0;
        let slot = value;
        'l0: {
            if slot.is_none() {
                break 'l0;
            }
        }
        let mut r0 = random;
        let r2 = r0;
        'l1: {
            if r2 == 20 {
                break 'l1;
            }
        }
        let r3 = slot;
        if let Some(r3) = r3 {
            r0 = load64(r3.as_ptr(), 0);
        }
        r0
    }

    holds!(
        regalloc_basic,
        regalloc_src_reg_mark,
        regalloc_and_spill,
        regalloc_three_regs,
        regalloc_after_call,
        regalloc_in_callee,
        regalloc_spill_jeq     => [LinuxSafe, XDP]
    );
    breaks!(
        regalloc_negative,
        regalloc_src_reg_negative,
        regalloc_and_spill_negative     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_scalar_ids.c:35` to `:144`, `linked_regs_bpf_k`,
/// `linked_regs_bpf_x_src`, `linked_regs_bpf_x_dst` and
/// `linked_regs_broken_link`: the time masked to `0xff` copied into `r1` and
/// `r2` (the last program breaks the link of `r1` with `r1 = 0`), a jump onto
/// the next instruction on `r1 > 7`, `r1 > r3` or `r0 > 7`, and the frame
/// pointer moved by `r0` (or by `r3 = 7`), which marks the linked copies
/// precise; `r1 = r1` and `r2 = r2` keep them live. `__success
/// __log_level(2) __flag(BPF_F_TEST_STATE_FREQ)` with the precision log
/// lines (`__msg("frame0: regs=r0 stack= before 4: (25) if r1 > 0x7 goto
/// pc+0")`, `__msg("frame0: parent state regs=r0,r1,r2 stack=:")`, and the
/// matching lines of the other three): the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn linked_regs_bpf_k(time: u64) -> u64 {
        let mut r0 = time;
        r0 &= 0xff;
        let r1 = r0;
        let r2 = r0;
        'insn5: {
            if r1 > 7 {
                break 'insn5;
            }
        }
        let frame = [0_u8; 0];
        let r3 = frame.as_ptr_range().end;
        let _r3 = r3.wrapping_add(offset(r0));
        let _r1 = identity(r1);
        let _r2 = identity(r2);
        0
    }

    #[inline(never)]
    fn linked_regs_bpf_x_src(time: u64) -> u64 {
        let mut r0 = time;
        r0 &= 0xff;
        let r1 = r0;
        let r2 = r0;
        let r3: u64 = 7;
        'insn6: {
            if r1 > r3 {
                break 'insn6;
            }
        }
        let frame = [0_u8; 0];
        let r4 = frame.as_ptr_range().end;
        let _r4 = r4.wrapping_add(offset(r0));
        let _r1 = identity(r1);
        let _r2 = identity(r2);
        0
    }

    #[inline(never)]
    fn linked_regs_bpf_x_dst(time: u64) -> u64 {
        let mut r0 = time;
        r0 &= 0xff;
        let r1 = r0;
        let r2 = r0;
        let r3: u64 = 7;
        'insn6: {
            if r1 > r3 {
                break 'insn6;
            }
        }
        let frame = [0_u8; 0];
        let r4 = frame.as_ptr_range().end;
        let _r4 = r4.wrapping_add(offset(r3));
        let _r0 = identity(r0);
        let _r1 = identity(r1);
        let _r2 = identity(r2);
        0
    }

    #[inline(never)]
    fn linked_regs_broken_link(time: u64) -> u64 {
        let mut r0 = time;
        r0 &= 0xff;
        let _r1 = r0;
        let r2 = r0;
        let r1: u64 = 0;
        'insn6: {
            if r0 > 7 {
                break 'insn6;
            }
        }
        let frame = [0_u8; 0];
        let r3 = frame.as_ptr_range().end;
        let _r3 = r3.wrapping_add(offset(r0));
        let _r1 = identity(r1);
        let _r2 = identity(r2);
        0
    }

    holds!(
        linked_regs_bpf_k,
        linked_regs_bpf_x_src,
        linked_regs_bpf_x_dst,
        linked_regs_broken_link     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_scalar_ids.c:217`, `precision_many_frames`: the time
/// masked to `0xff` passes through `r1` and `r6` into
/// `precision_many_frames__foo`, which copies it into its own `r6` and `r7`
/// and calls `precision_many_frames__bar`, which compares `r1 > 7` and moves
/// its frame pointer by `r1`. `__success __log_level(2)
/// __flag(BPF_F_TEST_STATE_FREQ)` with the precision log lines across the
/// three frames (`__msg("17: (0f) r2 += r1")` to `__msg("frame0: regs=r0
/// stack= before 1: (57) r0 &= 255")`): the kernel loads the program.
const _: () = {
    #[allow(non_snake_case)]
    #[inline(never)]
    fn precision_many_frames__bar(r1: u64) -> u64 {
        'insn14: {
            if r1 > 7 {
                break 'insn14;
            }
        }
        let _r6: u64 = 0;
        let _r7: u64 = 0;
        let frame = [0_u8; 0];
        let r2 = frame.as_ptr_range().end;
        let _r2 = r2.wrapping_add(offset(r1));
        0
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn precision_many_frames__foo(r1: u64) -> u64 {
        let r6 = r1;
        let r7 = r1;
        let r0 = precision_many_frames__bar(r1);
        let _r6 = identity(r6);
        let _r7 = identity(r7);
        r0
    }

    #[inline(never)]
    fn precision_many_frames(time: u64) -> u64 {
        let mut r0 = time;
        r0 &= 0xff;
        let r1 = r0;
        let r6 = r0;
        let r0 = precision_many_frames__foo(r1);
        let _r6 = identity(r6);
        r0
    }

    holds!(precision_many_frames      => [LinuxSafe, XDP]);
};

/// `progs/verifier_scalar_ids.c:286`, `precision_stack`: the time masked to
/// `0xff` spilled to `r10 - 8` passes in `r1` to `precision_stack__foo`,
/// which spills it to its own `r10 - 8` and `r10 - 16`, compares `r1 > 7`,
/// moves its frame pointer by `r1` and fills both slots. `__success
/// __log_level(2) __flag(BPF_F_TEST_STATE_FREQ)` with the precision log
/// lines through the spills (`__msg("12: (0f) r2 += r1")` to
/// `__msg("frame0: regs=r0 stack= before 1: (57) r0 &= 255")`): the kernel
/// loads the program.
const _: () = {
    #[allow(non_snake_case)]
    #[inline(never)]
    fn precision_stack__foo(r1: u64) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.len();
        frame[r10 - 8..r10].copy_from_slice(&r1.to_le_bytes());
        frame[r10 - 16..r10 - 8].copy_from_slice(&r1.to_le_bytes());
        'insn11: {
            if r1 > 7 {
                break 'insn11;
            }
        }
        let r2 = frame.as_ptr_range().end;
        let _r2 = r2.wrapping_add(offset(r1));
        let _r0 = load64(frame.as_ptr().wrapping_add(r10 - 8), 0);
        load64(frame.as_ptr().wrapping_add(r10 - 16), 0)
    }

    #[inline(never)]
    fn precision_stack(time: u64) -> u64 {
        let mut r0 = time;
        r0 &= 0xff;
        let r1 = r0;
        let mut frame = [0_u8; 8];
        let r10 = frame.len();
        frame[r10 - 8..r10].copy_from_slice(&r1.to_le_bytes());
        let _r0 = precision_stack__foo(r1);
        let _r0 = load64(frame.as_ptr().wrapping_add(r10 - 8), 0);
        0
    }

    holds!(precision_stack      => [LinuxSafe, XDP]);
};

/// `progs/verifier_scalar_ids.c:346`, `:392` and `:465`, `precision_two_ids`,
/// `linked_regs_too_many_regs` and `cjmp_no_linked_regs_trigger`: two times
/// masked to `0xff` copied into `r6`, `r7` and `r8`, `r9`, each pair
/// compared with 7 and moving the frame pointer; one time copied into `r1`
/// to `r5`, of which `r5` stays outside the linked record, compared with 7;
/// one time copied into `r1` and compared with 256. `__success
/// __log_level(2)` with the precision log lines of each program (and
/// `__flag(BPF_F_TEST_STATE_FREQ)` on the first two): the kernel loads each
/// program.
const _: () = {
    #[inline(never)]
    fn precision_two_ids(time_1: u64, time_2: u64) -> u64 {
        let mut r0 = time_1;
        r0 &= 0xff;
        let r6 = r0;
        let r7 = r0;
        let mut r0 = time_2;
        r0 &= 0xff;
        let r8 = r0;
        let r9 = r0;
        let r0: u64 = 0;
        'insn9: {
            if r7 > 7 {
                break 'insn9;
            }
        }
        'insn10: {
            if r9 > 7 {
                break 'insn10;
            }
        }
        let frame = [0_u8; 0];
        let mut r3 = frame.as_ptr_range().end;
        r3 = r3.wrapping_add(offset(r7));
        let _r3 = r3.wrapping_add(offset(r9));
        let _r6 = identity(r6);
        let _r8 = identity(r8);
        r0
    }

    #[inline(never)]
    fn linked_regs_too_many_regs(time: u64) -> u64 {
        let mut r0 = time;
        r0 &= 0xff;
        let r1 = r0;
        let r2 = r0;
        let r3 = r0;
        let r4 = r0;
        let r5 = r0;
        'insn8: {
            if r5 > 7 {
                break 'insn8;
            }
        }
        let _r1 = identity(r1);
        let _r2 = identity(r2);
        let _r3 = identity(r3);
        let _r4 = identity(r4);
        let _r5 = identity(r5);
        let frame = [0_u8; 0];
        let r7 = frame.as_ptr_range().end;
        let _r7 = r7.wrapping_add(offset(r0));
        0
    }

    #[inline(never)]
    fn cjmp_no_linked_regs_trigger(time: u64) -> u64 {
        let mut r0 = time;
        r0 &= 0xff;
        let r1 = r0;
        'insn4: {
            if r1 > 256 {
                break 'insn4;
            }
        }
        0
    }

    holds!(cjmp_no_linked_regs_trigger      => [LinuxSafe, XDP]);
    holds!(precision_two_ids, linked_regs_too_many_regs      => [LinuxSafe, XDP]);
};

/// `progs/verifier_scalar_ids.c:432`, `linked_regs_broken_link_2`: `r7` and
/// `r8` copy one random number, a second random `r0` is compared with 1, `r8
/// >= r0` jumps to `r0 = 42`, `r8 += r8` breaks the link, and `r7 == 0`
/// jumps over the division by the immediate zero, which a random `r7` other
/// than 0 reaches. `__failure __log_level(2) __flag(BPF_F_TEST_STATE_FREQ)
/// __msg("regs=r7 stack= before 5: (3d) if r8 >= r0") __msg("div by
/// zero")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn linked_regs_broken_link_2(random_1: u64, random_2: u64) -> u64 {
        let r0 = random_1;
        let r7 = r0;
        let r8 = r0;
        let r0 = random_2;
        'insn5: {
            if r0 > 1 {
                break 'insn5;
            }
        }
        'l1: {
            if r8 >= r0 {
                break 'l1;
            }
            let _r8 = r8.wrapping_add(r8);
            if r7 == 0 {
                break 'l1;
            }
            let _r0 = core::polyasm::ebpf::alu::<0x37, 0>(r0, 0);
        }
        42
    }

    breaks!(linked_regs_broken_link_2      => [LinuxSafe, XDP]);
};

/// `progs/verifier_scalar_ids.c:501` and `:548`, `check_ids_in_regsafe` and
/// `check_ids_in_regsafe_2`: two (three) times, one tied to the other on one
/// side of `r6 > r7`, then `r7 > 4` bounds `r7` alone on the other side, and
/// the frame pointer `r10 - 8` (`r10 - 16`) moves by the unbounded `r6`
/// before a byte load. `__failure __msg("register with unbounded min value")
/// __flag(BPF_F_TEST_STATE_FREQ)`: the kernel ends the load of both
/// programs.
const _: () = {
    #[inline(never)]
    fn check_ids_in_regsafe(time_r7: u64, time_r6: u64) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.len();
        let r1: u64 = 0;
        frame[r10 - 8..r10].copy_from_slice(&r1.to_le_bytes());
        let mut r9 = frame.as_ptr();
        let mut r7 = time_r7;
        let r6 = time_r6;
        if r6 <= r7 {
            r7 = r6;
        }
        if r7 <= 4 {
            r9 = r9.wrapping_add(offset(r6));
            let _r0 = load8(r9, 0);
        }
        0
    }

    #[inline(never)]
    fn check_ids_in_regsafe_2(time_r8: u64, time_r7: u64, time_r6: u64) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.len();
        let r1: u64 = 0;
        frame[r10 - 8..r10].copy_from_slice(&r1.to_le_bytes());
        let mut r9 = frame.as_ptr().wrapping_add(r10 - 16);
        let r8 = time_r8;
        let r7 = time_r7;
        let mut r6 = time_r6;
        let _r0: u64 = 0;
        if r6 > r7 {
            r6 = r8;
        } else {
            r6 = r7;
        }
        if r7 <= 4 {
            r9 = r9.wrapping_add(offset(r6));
            r9 = r9.wrapping_add(offset(r7));
            r9 = r9.wrapping_add(offset(r8));
            let _r0 = load8(r9, 0);
        }
        0
    }

    breaks!(check_ids_in_regsafe, check_ids_in_regsafe_2      => [LinuxSafe, XDP]);
};

/// `progs/verifier_scalar_ids.c:610` and `:649`, `no_scalar_id_for_const`
/// and `no_scalar_id_for_const32`: the two sides of `r0 > 7` give `r3` and
/// `r4` the constant 0 from one register or from two (`r1 ^= r1`, `w1 ^=
/// w1`), and `r3 == r4` (`w3 == w4`) jumps onto the next instruction.
/// `__success __log_level(2) __flag(BPF_F_TEST_STATE_FREQ)` with
/// `__msg("frame 0: propagating r3,r4")`, `__msg("14: safe")` and
/// `__msg("processed 18 insns")`: the kernel loads both programs.
const _: () = {
    #[allow(clippy::eq_op)]
    #[inline(never)]
    fn no_scalar_id_for_const(time: u64) -> u64 {
        let r0 = time;
        let r3;
        let r4;
        if r0 <= 7 {
            let mut r1: u64 = 0;
            r1 ^= r1;
            r1 = identity(r1);
            r3 = r1;
            r4 = r1;
        } else {
            let mut r1: u64 = 0;
            r1 ^= r1;
            let mut r2: u64 = 0;
            r2 ^= r2;
            r3 = r1;
            r4 = r2;
        }
        'insn15: {
            if r3 == r4 {
                break 'insn15;
            }
        }
        0
    }

    #[allow(clippy::eq_op)]
    #[inline(never)]
    fn no_scalar_id_for_const32(time: u64) -> u64 {
        let r0 = time;
        let r3;
        let r4;
        if r0 <= 7 {
            let mut r1 = u64::from(0_u32);
            r1 = u64::from(low32(r1) ^ low32(r1));
            r1 = u64::from(low32(r1));
            r3 = u64::from(low32(r1));
            r4 = u64::from(low32(r1));
        } else {
            let mut r1 = u64::from(0_u32);
            r1 = u64::from(low32(r1) ^ low32(r1));
            let mut r2 = u64::from(0_u32);
            r2 = u64::from(low32(r2) ^ low32(r2));
            r3 = u64::from(low32(r1));
            r4 = u64::from(low32(r2));
        }
        'insn15: {
            if low32(r3) == low32(r4) {
                break 'insn15;
            }
        }
        0
    }

    holds!(no_scalar_id_for_const, no_scalar_id_for_const32      => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/verifier_scalar_ids.c:693` to `:819`,
/// `ignore_unique_scalar_ids_cur`, `ignore_unique_scalar_ids_old`,
/// `two_nil_old_ids_one_cur_id` and `two_old_ids_one_cur_id`: times masked
/// to `0xff` whose copies keep a unique scalar id or meet one on a side of
/// `r6 > 7` (`r1 &= 0xff`) or of `r6 > r7` (`r6 = r7`), and the frame
/// pointer moves by them. `__success __log_level(2)
/// __flag(BPF_F_TEST_STATE_FREQ)` with `__msg("from 6 to 8: safe")
/// __msg("processed 12 insns")`, `__msg("9: safe") __msg("processed 13
/// insns")`, `__msg("12: safe") __msg("processed 17 insns")` and
/// `__msg("16: (95) exit") __msg("processed 22 insns")`: the kernel loads
/// each program.
const _: () = {
    #[inline(never)]
    fn ignore_unique_scalar_ids_cur(time_1: u64, time_2: u64) -> u64 {
        let r6 = time_1;
        let mut r0 = time_2;
        r0 &= 0xff;
        let mut r1 = r0;
        let r0: u64 = 0;
        if r6 <= 7 {
            r1 &= 0xff;
        }
        let frame = [0_u8; 0];
        let r2 = frame.as_ptr_range().end;
        let _r2 = r2.wrapping_add(offset(r1));
        r0
    }

    #[inline(never)]
    fn ignore_unique_scalar_ids_old(time_1: u64, time_2: u64) -> u64 {
        let r6 = time_1;
        let mut r0 = time_2;
        r0 &= 0xff;
        let mut r1 = r0;
        let r0: u64 = 0;
        if r6 > 7 {
            r1 &= 0xff;
        }
        let frame = [0_u8; 0];
        let r2 = frame.as_ptr_range().end;
        let _r2 = r2.wrapping_add(offset(r1));
        r0
    }

    #[inline(never)]
    fn two_nil_old_ids_one_cur_id(time_1: u64, time_2: u64) -> u64 {
        let mut r0 = time_1;
        r0 &= 0xff;
        let mut r6 = r0;
        r6 = r6.wrapping_mul(1);
        let mut r0 = time_2;
        r0 &= 0xff;
        let mut r7 = r0;
        r7 = r7.wrapping_mul(1);
        let r0: u64 = 0;
        if r6 > r7 {
            r6 = r7;
        }
        let frame = [0_u8; 0];
        let mut r2 = frame.as_ptr_range().end;
        r2 = r2.wrapping_add(offset(r6));
        let _r2 = r2.wrapping_add(offset(r7));
        r0
    }

    #[inline(never)]
    fn two_old_ids_one_cur_id(time_1: u64, time_2: u64) -> u64 {
        let mut r0 = time_1;
        r0 &= 0xff;
        let mut r6 = r0;
        let r8 = r0;
        let mut r0 = time_2;
        r0 &= 0xff;
        let r7 = r0;
        let r9 = r0;
        let r0: u64 = 0;
        if r6 > r7 {
            r6 = r7;
        }
        let frame = [0_u8; 0];
        let mut r2 = frame.as_ptr_range().end;
        r2 = r2.wrapping_add(offset(r6));
        let _r2 = r2.wrapping_add(offset(r7));
        let _r9 = r9.wrapping_add(r8);
        r0
    }

    holds!(
        ignore_unique_scalar_ids_cur,
        ignore_unique_scalar_ids_old,
        two_nil_old_ids_one_cur_id,
        two_old_ids_one_cur_id     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_scalar_ids.c:901`, `linked_regs_and_subreg_def`: the
/// time below `0x80000000` in `w1 = w0`, compared on `w0 < 10`, keeps the
/// high half of `r1` at 0, so `r1 >>= 32` returns 0.
/// `__flag(BPF_F_TEST_RND_HI32) __success __retval(0) __log_level(2)
/// __msg("4: (77) r1 >>= 32 ; R1=0")` with the translated `__xlated("w1 =
/// w0")` and `__xlated("r1 >>= 32")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn linked_regs_and_subreg_def(time: u64) -> u64 {
        let mut r0 = time;
        r0 &= 0x7fffffff;
        let mut r1 = u64::from(low32(r0));
        'insn4: {
            if low32(r0) < 10 {
                break 'insn4;
            }
        }
        r1 >>= 32;
        r1
    }

    holds!(linked_regs_and_subreg_def      => [LinuxSafe, XDP]);
};

/// `progs/verifier_scalar_ids.c:939`, `ldsx_fill_scalar_id_not_shared`:
/// bit 31 of a value word spilled as 4 bytes to `r10 - 8`, filled back
/// sign-extended into `r4` and zero-extended into `r5`; `r5 ==
/// 0x80000000` leaves `r4` at -1, so `r4 >> 63` answers 1 and the byte load
/// at `r0 + r4 + 7` reaches offset 8 of the 8-byte value. `__failure
/// __msg("R0 max value is outside of the allowed memory range")`: the
/// kernel ends the load.
const _: () = {
    #[inline(never)]
    fn ldsx_fill_scalar_id_not_shared(value: Option<&[u8; 8]>) -> u64 {
        let mut frame = [0_u8; 8];
        let r1: u64 = 0;
        frame.copy_from_slice(&r1.to_le_bytes());
        if let Some(value) = value {
            let mut r0 = value.as_ptr();
            let mut r7 = load32(r0, 0);
            let r2: u64 = 0x80000000;
            r7 &= r2;
            let _r6 = r7;
            frame[..4].copy_from_slice(&low32(r7).to_le_bytes());
            let mut r4 = i64::from(i32::from_le_bytes([
                frame[0], frame[1], frame[2], frame[3],
            ]))
            .cast_unsigned();
            let r5 = u64::from(u32::from_le_bytes([
                frame[0], frame[1], frame[2], frame[3],
            ]));
            if r5 == r2 {
                r4 >>= 63;
                r0 = r0.wrapping_add(offset(r4));
                let _r0 = load8(r0, 7);
            }
        }
        0
    }

    breaks!(ldsx_fill_scalar_id_not_shared      => [LinuxSafe, XDP]);
};

/// `progs/verifier_linked_scalars.c:12`, `scalars` ("scalars: find linked
/// scalars"): `r1 = 0x80000001 / 1` copied into `r2` and `r4`, `w2 +=
/// 0x7FFFFFFF` wraps to 0, and the side of `r2 == 0` moves the frame pointer
/// by `(1 - (r4 >> 63)) * 0x7FFFFFFF` before the byte store at `r3 - 1`.
/// `__failure __msg("math between fp pointer and 2147483647 is not
/// allowed")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn scalars() -> u64 {
        let r0: u64 = 0;
        let mut r1: u64 = 0x80000001;
        r1 = div64(r1, 1);
        let mut r2 = r1;
        let mut r4 = r1;
        r2 = u64::from(low32(r2).wrapping_add(0x7FFFFFFF));
        r4 = u64::from(low32(r4).wrapping_add(0));
        if r2 != 0 {
            return r0;
        }
        r4 >>= 63;
        let mut r3: u64 = 1;
        r3 = r3.wrapping_sub(r4);
        r3 = r3.wrapping_mul(0x7FFFFFFF);
        let mut frame = [0_u8; 1];
        let r3 = frame.as_mut_ptr_range().end.wrapping_add(offset(r3));
        store8(r3, -1, r0);
        r0
    }

    breaks!(scalars      => [LinuxSafe, XDP]);
};

/// `progs/verifier_linked_scalars.c:45` to `:175`,
/// `sync_linked_regs_preserves_id`, `scalars_neg`, `scalars_neg_sub`,
/// `scalars_neg_alu32_add`, `scalars_neg_alu32_sub`, `scalars_pos` and
/// `scalars_sub_neg_imm`: a random byte `r0` and its copy `r1` moved by a
/// constant (`+ 4`, `+ -4`, `- 4`, `- -4`, or `w1` for the 32-bit forms); the
/// comparison of the copy hands its range back to `r0`, so the division by
/// the immediate zero past `r0 >= 10` or `r0 != 0` stands on a dead path.
/// `__success`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn sync_linked_regs_preserves_id(random: u64) -> u64 {
        const PROGRAM: [u64; 10] = [
            0x0000_00ff_0000_0057,
            0x0000_0000_0000_01bf,
            0x0000_0004_0000_0107,
            0x0000_000a_0004_01a5,
            0x0000_0000_0000_02bf,
            0x0000_000e_0002_01a5,
            0x0000_000a_0001_0035,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 10, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn scalars_neg(random: u64) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_00ff_0000_0057,
            0x0000_0000_0000_01bf,
            0xffff_fffc_0000_0107,
            0x0000_0000_0002_01c5,
            0x0000_0000_0001_0055,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn scalars_neg_sub(random: u64) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_00ff_0000_0057,
            0x0000_0000_0000_01bf,
            0x0000_0004_0000_0117,
            0x0000_0000_0002_01c5,
            0x0000_0000_0001_0055,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn scalars_neg_alu32_add(random: u32) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_00ff_0000_0054,
            0x0000_0000_0000_01bc,
            0xffff_fffc_0000_0104,
            0x0000_0000_0002_01c6,
            0x0000_0000_0001_0056,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, u64::from(random), &[])
    }

    #[inline(never)]
    fn scalars_neg_alu32_sub(random: u32) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_00ff_0000_0054,
            0x0000_0000_0000_01bc,
            0x0000_0004_0000_0114,
            0x0000_0000_0002_01c6,
            0x0000_0000_0001_0056,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, u64::from(random), &[])
    }

    #[inline(never)]
    fn scalars_pos(random: u64) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_00ff_0000_0057,
            0x0000_0000_0000_01bf,
            0x0000_0004_0000_0107,
            0x0000_0006_0002_01a5,
            0x0000_0000_0001_0055,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn scalars_sub_neg_imm(random: u64) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_00ff_0000_0057,
            0x0000_0000_0000_01bf,
            0xffff_fffc_0000_0117,
            0x0000_0006_0002_01a5,
            0x0000_0000_0001_0055,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, random, &[])
    }

    holds!(
        sync_linked_regs_preserves_id,
        scalars_neg,
        scalars_neg_sub,
        scalars_neg_alu32_add,
        scalars_neg_alu32_sub,
        scalars_pos,
        scalars_sub_neg_imm     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_linked_scalars.c:197`, `scalars_double_add`: `r1 = r0 +
/// 2 + 2` clears the link, so `r1 < 6` hands nothing back to `r0` and the
/// division by the immediate zero past `r0 != 0` stands on a live path.
/// `__failure __msg("div by zero")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn scalars_double_add(random: u64) -> u64 {
        const PROGRAM: [u64; 9] = [
            0x0000_00ff_0000_0057,
            0x0000_0000_0000_01bf,
            0x0000_0002_0000_0107,
            0x0000_0002_0000_0107,
            0x0000_0006_0002_01a5,
            0x0000_0000_0001_0055,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 9, 0>(&PROGRAM, random, &[])
    }

    breaks!(scalars_double_add      => [LinuxSafe, XDP]);
};

/// `progs/verifier_linked_scalars.c:222` to `:384`,
/// `scalars_sync_delta_overflow`, `scalars_sync_delta_overflow_large_range`,
/// `scalars_alu32_big_offset`, `scalars_alu32_wrap` and
/// `scalars_alu32_zext_linked_reg`: copies of one random number moved by
/// `INT_MIN` and 1, by `INT_MAX` and -1, by `w1 += 0x7FFFFFFF`, by `w1 +=
/// 0x100` over `w0 | 0xffffff00`, or by `w7 += 1` over `w6 = w0`; the
/// comparisons of one copy hand a range to the other that keeps the
/// division by the immediate zero on a dead path. `__success`: the kernel
/// loads each program.
const _: () = {
    #[inline(never)]
    fn scalars_sync_delta_overflow(random: u64) -> u64 {
        const PROGRAM: [u64; 10] = [
            0x0000_00ff_0000_0057,
            0x0000_0000_0000_01bf,
            0x0000_0000_0000_02bf,
            0x8000_0000_0000_0107,
            0x0000_0001_0000_0207,
            0x0000_0064_0002_02c5,
            0x0000_0000_0001_01c5,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 10, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn scalars_sync_delta_overflow_large_range(random: u64) -> u64 {
        const PROGRAM: [u64; 10] = [
            0x0000_00ff_0000_0057,
            0x0000_0000_0000_01bf,
            0x0000_0000_0000_02bf,
            0x7fff_ffff_0000_0107,
            0xffff_ffff_0000_0207,
            0x0000_0000_0002_02c5,
            0x0000_0000_0001_0175,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 10, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn scalars_alu32_big_offset(random: u32) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_00ff_0000_0054,
            0x0000_0000_0000_01bc,
            0x7fff_ffff_0000_0104,
            0x0000_0000_0002_0176,
            0x0000_0000_0001_0056,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, u64::from(random), &[])
    }

    #[inline(never)]
    fn scalars_alu32_wrap(random: u32) -> u64 {
        const PROGRAM: [u64; 10] = [
            0xffff_ff00_0000_0044,
            0x0000_0000_0000_01bf,
            0x0000_0100_0000_0104,
            0x0000_0080_0004_0125,
            0x0000_0000_0000_02bf,
            0x0000_0020_0000_0277,
            0x0000_0000_0001_0215,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 10, 0>(&PROGRAM, u64::from(random), &[])
    }

    #[inline(never)]
    fn scalars_alu32_zext_linked_reg(random: u32) -> u64 {
        const PROGRAM: [u64; 11] = [
            0x0000_0000_0000_06bc,
            0x0000_0000_0000_67bf,
            0x0000_0001_0000_0704,
            0xffff_ffff_0000_0818,
            0x0000_0000_0000_0000,
            0x0000_0000_0003_86ad,
            0x0000_0020_0000_0777,
            0x0000_0000_0001_0715,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 11, 0>(&PROGRAM, u64::from(random), &[])
    }

    holds!(
        scalars_sync_delta_overflow,
        scalars_sync_delta_overflow_large_range,
        scalars_alu32_big_offset,
        scalars_alu32_wrap,
        scalars_alu32_zext_linked_reg     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_linked_scalars.c:298`, `:389` and `:424`,
/// `scalars_alu32_basic`, `scalars_alu32_alu64_cross_type` and
/// `scalars_alu32_alu64_regsafe_pruning`: `w1 += 1` over the 64-bit
/// `RET_INTEGER` of `bpf_get_prandom_u32` in `r1` leaves `r0 >> 32` free
/// past `r1 > 10`; `w7 += 1` and `r8 += 2` over one
/// `w6` keep `r8` at 2 and above past `r7 >= 0xFFFFFFFF`; and the 64-bit
/// path `r7 += 1` keeps `r7 >> 32` at 1 past `r6 >= 0xFFFFFFFF`; each
/// reaches the division by the immediate zero. `__failure __msg("div by
/// zero")` (the third with `__flag(BPF_F_TEST_STATE_FREQ)`): the kernel ends
/// the load of each program.
const _: () = {
    #[inline(never)]
    fn scalars_alu32_basic(random: u64) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_0000_0000_01bf,
            0x0000_0001_0000_0104,
            0x0000_000a_0003_0125,
            0x0000_0020_0000_0077,
            0x0000_0000_0001_0015,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn scalars_alu32_alu64_cross_type(random: u32) -> u64 {
        const PROGRAM: [u64; 13] = [
            0x0000_0000_0000_06bc,
            0x0000_0000_0000_67bf,
            0x0000_0001_0000_0704,
            0x0000_0000_0000_68bf,
            0x0000_0002_0000_0807,
            0xffff_ffff_0000_0918,
            0x0000_0000_0000_0000,
            0x0000_0000_0003_97ad,
            0x0000_0000_0001_0825,
            0x0000_0000_0001_0005,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 13, 0>(&PROGRAM, u64::from(random), &[])
    }

    #[inline(never)]
    fn scalars_alu32_alu64_regsafe_pruning(
        random_1: u32,
        random_2: u64,
    ) -> u64 {
        let r0 = u64::from(random_1);
        let r6 = u64::from(low32(r0));
        let mut r7 = r6;
        let r0 = random_2;
        if r0 > 0 {
            r7 = r7.wrapping_add(1);
        } else {
            r7 = u64::from(low32(r7).wrapping_add(1));
        }
        let r9: u64 = 0xFFFFffff;
        if r6 < r9 {
            return 0;
        }
        r7 >>= 32;
        if r7 == 0 {
            return 0;
        }
        let _r0 = core::polyasm::ebpf::alu::<0x37, 0>(r0, 0);
        0
    }

    breaks!(
        scalars_alu32_basic,
        scalars_alu32_alu64_cross_type,
        scalars_alu32_alu64_regsafe_pruning     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_linked_scalars.c:461`, `alu32_negative_offset`: a random
/// `int` from 5 to 9 indexes the 5-byte `volatile char path[5]` at `off -
/// 5`, and `__sink(path[0])` reads it back. `__success`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn alu32_negative_offset(random: u32) -> u64 {
        let mut path = [0_u8; 5];
        let offset_slot = random.cast_signed();
        let off = offset_slot;
        if off >= 5 && off < 10 {
            path[offset(u64::from(off.wrapping_sub(5).cast_unsigned()))] = b'.';
        }
        u64::from(path[0])
    }

    holds!(alu32_negative_offset      => [LinuxSafe, XDP]);
};

/// `progs/verifier_linked_scalars.c:484`, `spurious_precision_marks`: a
/// `bpf_iter_num` from 0 to 10 whose element fills `r7` and `r8`; one side
/// of `r7 > r8` ties `r2` to `r7`, the other calls `bpf_get_prandom_u32`,
/// and `r7 <= 42` and `r7 <= 0xffffFFFF` jump onto the next instruction
/// before the loop closes. `__success __flag(BPF_F_TEST_STATE_FREQ)`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn spurious_precision_marks(random: u64) -> u64 {
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            let r0 = next_number(&mut numbers_0, &mut numbers_0_value);
            if r0.is_null() {
                break;
            }
            let r7 = load32(r0, 0);
            let r8 = load32(r0, 0);
            if r7 > r8 {
                let _r0 = random;
            } else {
                let _r2 = r7;
            }
            'insn15: {
                if r7 <= 42 {
                    break 'insn15;
                }
            }
            'insn16: {
                if r7 <= i64::from(0xffffFFFF_u32.cast_signed()).cast_unsigned()
                {
                    break 'insn16;
                }
            }
        }

        0
    }

    holds!(spurious_precision_marks      => [LinuxSafe, XDP]);
};

/// `progs/verifier_linked_scalars.c:545` to `:629`,
/// `scalars_self_add_clears_id`, `scalars_self_add_alu32_clears_id`,
/// `scalars_stale_delta_from_cleared_id` and
/// `scalars_stale_delta_from_cleared_id_alu32`: `r6 += r6` over `r7 == 1`
/// answers 2, which fails `r6 == 3`; `r6 = (r0 + 5) ^ 0` copied into `r8 +
/// 3` and `r9` answers 13 past `r9 == 10`, which fails `r8 == 8`; each
/// reaches the division by the immediate zero. `__failure __msg("div by
/// zero")`: the kernel ends the load of each program.
const _: () = {
    #[allow(clippy::eq_op)]
    #[inline(never)]
    fn scalars_self_add_clears_id(random_1: u64, random_2: u64) -> u64 {
        let mut r6 = random_1;
        let r7 = r6;
        let r8 = random_2;
        let r9 = r8;
        if r7 != 1 {
            return 0;
        }
        r6 = r6.wrapping_add(r6);
        if r7 == r9 {
            return 0;
        }
        if r6 == 3 {
            return 0;
        }
        let _r0 = core::polyasm::ebpf::alu::<0x37, 0>(random_2, 0);
        0
    }

    #[allow(clippy::eq_op)]
    #[inline(never)]
    fn scalars_self_add_alu32_clears_id(random_1: u32, random_2: u32) -> u64 {
        let mut r6 = u64::from(random_1);
        let r7 = u64::from(low32(r6));
        let r8 = u64::from(random_2);
        let r9 = u64::from(low32(r8));
        if low32(r7) != 1 {
            return 0;
        }
        r6 = u64::from(low32(r6).wrapping_add(low32(r6)));
        if low32(r7) == low32(r9) {
            return 0;
        }
        if low32(r6) == 3 {
            return 0;
        }
        let _r0 = core::polyasm::ebpf::alu::<0x37, 0>(u64::from(random_2), 0);
        0
    }

    #[inline(never)]
    fn scalars_stale_delta_from_cleared_id(random: u64) -> u64 {
        const PROGRAM: [u64; 11] = [
            0x0000_0000_0000_06bf,
            0x0000_0005_0000_0607,
            0x0000_0000_0000_06a7,
            0x0000_0000_0000_68bf,
            0x0000_0003_0000_0807,
            0x0000_0000_0000_69bf,
            0x0000_000a_0002_0955,
            0x0000_0008_0001_0815,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 11, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn scalars_stale_delta_from_cleared_id_alu32(random: u32) -> u64 {
        const PROGRAM: [u64; 11] = [
            0x0000_0000_0000_06bc,
            0x0000_0005_0000_0604,
            0x0000_0000_0000_06a4,
            0x0000_0000_0000_68bc,
            0x0000_0003_0000_0804,
            0x0000_0000_0000_69bc,
            0x0000_000a_0002_0956,
            0x0000_0008_0001_0816,
            0x0000_0000_0000_0037,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 11, 0>(&PROGRAM, u64::from(random), &[])
    }

    breaks!(
        scalars_self_add_clears_id,
        scalars_self_add_alu32_clears_id,
        scalars_stale_delta_from_cleared_id,
        scalars_stale_delta_from_cleared_id_alu32     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_linked_scalars.c:663`, `add_const_base_id_pruning`
/// ("linked scalars: add_const base_id must be consistent for pruning"):
/// the side of `r6 >= 1` ties `r3 = r4 + 10` to an `r4` unrelated to `r2`,
/// so `r2 < 6` leaves `r3 - 10` from 0 to 255, and the byte store at `r10 -
/// 16 + r3` reaches past the frame. `__failure __msg("invalid
/// variable-offset") __flag(BPF_F_TEST_STATE_FREQ)`: the kernel ends the
/// load.
const _: () = {
    #[inline(never)]
    fn add_const_base_id_pruning(random_1: u64, random_2: u64) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.len();
        let r1: u64 = 0;
        frame[r10 - 16..r10 - 8].copy_from_slice(&r1.to_le_bytes());
        let mut r6 = random_1;
        r6 &= 1;
        let mut r2;
        let mut r3;
        if r6 < 1 {
            let r0 = random_2;
            r2 = r0;
            r2 &= 0xff;
            r3 = r2;
            r3 = r3.wrapping_add(10);
        } else {
            let r0 = random_2;
            r2 = r0;
            r2 &= 0xff;
            let mut r4 = r0;
            r4 &= 0xff;
            r3 = r4;
            r3 = r3.wrapping_add(10);
        }
        let r6: u64 = 0;
        if r2 < 6 {
            r3 = r3.wrapping_sub(10);
            let mut r9 = frame.as_mut_ptr().wrapping_add(r10 - 16);
            r9 = r9.wrapping_add(offset(r3));
            store8(r9, 0, r6);
        }
        0
    }

    breaks!(add_const_base_id_pruning      => [LinuxSafe, XDP]);
};
