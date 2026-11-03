use core::{mem::MaybeUninit, ptr};

use super::*;

/// `progs/verifier_helper_access_var_len.c:449` to `:621`, the null pointer
/// and the zero size of `bpf_csum_diff`, whose `from` takes null
/// (`ARG_PTR_TO_MEM_OR_NULL`), in a `tc` program ("helper access to variable
/// memory: size = 0 allowed on NULL (ARG_PTR_TO_MEM_OR_NULL)" to "size
/// possible = 0 allowed on != NULL packet pointer (ARG_PTR_TO_MEM_OR_NULL)"):
/// `from = 0` with size 0; `from = 0` with the context word `len` round
/// tripped through `r10 - 128` and `& 64`; the frame slot `r10 - 8` (stored
/// 0) with size `0 & 8`; the 8-byte value of `map_hash_8b` with size 0; the
/// frame slot with the value word at most 8 (stored there); the value with
/// its own word at most 8; and the packet past the check of 8 bytes with
/// its first word at most 8. Each returns the answer of `bpf_csum_diff`,
/// and a failed check returns `r0` (the null value of the lookup, or the
/// moved packet pointer). `__success __retval(0)`, `__failure __msg("R1
/// type=scalar expected=fp")` and `__success __retval(0)` for the other
/// five, the last with `__flag(BPF_F_ANY_ALIGNMENT)`: the kernel loads six
/// programs and ends the load of the second.
/// The original accepts these address exits for its declared program type.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
const _: () = {
    #[inline(never)]
    fn ptr_to_mem_or_null_1() -> u64 {
        let r1: u64 = 0;
        let r2: u64 = 0;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            ptr::with_exposed_provenance(offset(r1)),
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_2(context: &[u64; 24]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let r2 = load32(ptr::from_ref(context).cast::<u8>(), 0);
        let r1: u64 = 0;
        store64(r10, -128, r2);
        let mut r2 = load64(r10, -128);
        r2 &= 64;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            ptr::with_exposed_provenance(offset(r1)),
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_3() -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r1 = r10.wrapping_offset(-8);
        let mut r2: u64 = 0;
        store64(r1, 0, r2);
        r2 &= 8;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_4(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr();
        let r2: u64 = 0;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_5(value: Option<&[u8; 8]>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r2 = load64(r0.as_ptr(), 0);
        if r2 > 8 {
            return address(r0.as_ptr());
        }
        let r1 = r10.wrapping_offset(-8);
        store64(r1, 0, r2);
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn ptr_to_mem_or_null_5_scalar_return(value: Option<&[u8; 8]>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r2 = load64(r0.as_ptr(), 0);
        if r2 > 8 {
            return r2;
        }
        let r1 = r10.wrapping_offset(-8);
        store64(r1, 0, r2);
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_6(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr();
        let r2 = load64(r0.as_ptr(), 0);
        if r2 > 8 {
            return address(r0.as_ptr());
        }
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn ptr_to_mem_or_null_6_scalar_return(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_ptr();
        let r2 = load64(r0.as_ptr(), 0);
        if r2 > 8 {
            return r2;
        }
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn ptr_to_mem_or_null_7(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r6 = packet.start;
        let r3 = packet.end;
        let r0 = r6.wrapping_add(8);
        if r0 > r3 {
            return address(r0);
        }
        let r1 = r6;
        let r2 = load64(r6, 0);
        if r2 > 8 {
            return address(r0);
        }
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn ptr_to_mem_or_null_7_scalar_return(packet: &[u8]) -> u64 {
        let packet_len = packet.len();
        let packet = packet.as_ptr_range();
        let r6 = packet.start;
        let r3 = packet.end;
        let r0 = r6.wrapping_add(8);
        if r0 > r3 || packet_len < 8 {
            return packet_len as u64;
        }
        let r1 = r6;
        let r2 = load64(r6, 0);
        if r2 > 8 {
            return r2;
        }
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    holds!(
        ptr_to_mem_or_null_1,
        ptr_to_mem_or_null_3,
        ptr_to_mem_or_null_4     => [LinuxSafe, XDP]);
    holds!(
        ptr_to_mem_or_null_5_scalar_return,
        ptr_to_mem_or_null_6_scalar_return     => [LinuxSafe, XDP]);
    holds!(ptr_to_mem_or_null_7_scalar_return      => [LinuxSafe, XDP]);
    breaks!(ptr_to_mem_or_null_2      => [LinuxSafe, XDP]);

    breaks!(ptr_to_mem_or_null_5 => [LinuxSafe, XDP]);

    breaks!(ptr_to_mem_or_null_6 => [LinuxSafe, XDP]);

    breaks!(ptr_to_mem_or_null_7 => [LinuxSafe, XDP]);
};

/// `progs/verifier_helper_value_access.c:679` to `:973`, a 1-byte store of
/// 0 at `value + word`, `word` the first 4 bytes of the value (the first 8
/// for the two `bad access` programs of the signed checks), on the side of
/// a bounds check ("helper access to map: bounds check using <, good
/// access" to "bounds check using s<=, bad access"): on the side `word <
/// 32` and on the side `word >= 32`; on the side `word <= 32` and on the
/// side `word > 32`; on the side `word s< 32` past `word s>= 0`, past `word
/// s>= -3` (twice), on the side `word s<= 32` past `word s> 0`, past `word
/// s> -3` (twice). Each returns 0. `__success`, `__failure __msg("R1
/// unbounded memory access")`, `__success`, `__failure __msg("R1 unbounded
/// memory access")`, `__success` (twice), `__failure __msg("R1 min value is
/// negative")`, `__success` (twice) and `__failure __msg("R1 min value is
/// negative")`: the kernel loads six programs and ends the load of four.
const _: () = {
    #[inline(never)]
    fn bounds_check_using_good_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 < 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn bounds_check_using_bad_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 >= 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn bounds_check_using_good_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 <= 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn bounds_check_using_bad_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 > 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_good_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 < 32 && r3 >= 0 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn using_s_good_access_2_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 < 32 && r3 >= -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_bad_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load64(r1, 0).cast_signed();
        if r3 < 32 && r3 >= -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_good_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 <= 32 && r3 > 0 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn using_s_good_access_2_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 <= 32 && r3 > -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_bad_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load64(r1, 0).cast_signed();
        if r3 <= 32 && r3 > -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    holds!(
        bounds_check_using_good_access_1,
        bounds_check_using_good_access_2,
        check_using_s_good_access_1,
        using_s_good_access_2_1,
        check_using_s_good_access_2,
        using_s_good_access_2_2     => [LinuxSafe, XDP]
    );
    breaks!(
        bounds_check_using_bad_access_1,
        bounds_check_using_bad_access_2,
        check_using_s_bad_access_1,
        check_using_s_bad_access_2     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_jit_inline.c:7` and `:24`, `inline_bpf_get_current_task`
/// and `inline_bpf_get_smp_processor_id`: an `fentry` program calls
/// `bpf_get_current_task` and `bpf_get_smp_processor_id` and returns 0.
/// `__success __retval(0)`, with the inlined form the JIT emits per
/// architecture (`__jited("\taddq\t%gs:{{.*}}, %rax")` on x86-64, `mrs x8,
/// SP_EL0` on arm64, `mv a5, tp` on riscv64, `move $a5, $tp` and `ld.wu $a5,
/// $tp, 16` on loongarch): the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn inline_bpf_get_smp_processor_id(scalars: &mut &[u64]) -> u64 {
        next_scalar(scalars);
        0
    }

    holds!(
        inline_bpf_get_smp_processor_id     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_int_ptr.c:8`.
const _: () = {
    #[inline(never)]
    fn arg_ptr_to_long_uninitialized() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0x00303036;
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 4;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        let r4 = r7;
        bpf_strtoul(r1, r2, r3, r4.cast());
        1
    }

    #[inline(never)]
    fn ptr_to_long_half_uninitialized() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0x00303036;
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 4;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store32(r7, 0, r0);
        let r4 = r7;
        bpf_strtoul(r1, r2, r3, r4.cast());
        0
    }

    #[inline(never)]
    fn arg_ptr_to_long_misaligned() -> u64 {
        let mut frame = MaybeUninit::<[u8; 20]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(20);
        let mut r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0x00303036;
        store64(r7, 0, r0);
        let _r1 = r7;
        let _r2: u64 = 4;
        let _r3: u64 = 0;
        r7 = r7.wrapping_offset(-12);
        let r0: u64 = 0;
        store32(r7, 0, r0);
        store64(r7, 4, r0);
        let _r4 = r7;
        let _r0 = ended();
        1
    }

    #[inline(never)]
    fn to_long_size_sizeof_long() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-16);
        let r0: u64 = 0x00303036;
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 4;
        let r3: u64 = 0;
        r7 = r7.wrapping_add(12);
        store32(r7, 0, r0);
        let r4 = r7;
        bpf_strtoul(r1, r2, r3, r4.cast());
        1
    }

    #[inline(never)]
    fn arg_ptr_to_long_initialized() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0x00303036;
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 4;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store64(r7, 0, r0);
        let r4 = r7;
        bpf_strtoul(r1, r2, r3, r4.cast());
        1
    }

    holds!(
        arg_ptr_to_long_uninitialized,
        ptr_to_long_half_uninitialized,
        arg_ptr_to_long_initialized     => [LinuxSafe, XDP]
    );
    breaks!(
        arg_ptr_to_long_misaligned,
        to_long_size_sizeof_long     => [LinuxSafe, XDP]
    );
};

/// `progs/csum_diff_test.c:20`, `compute_checksum`, once per load of
/// `prog_tests/test_csum_diff.c`: the `tc` program halves the frozen
/// `.rodata` lengths `to_buff_len` and `from_buff_len` into `to_len_half`
/// and `from_len_half`, takes `bpf_csum_diff(from_buff, from_buff_len,
/// to_buff, to_buff_len, seed)` as the `short` `result2` over the 512-byte
/// globals `from_buff` and `to_buff` and the `unsigned short` global
/// `seed`, stores into the `short` global `result` the checksum of the first
/// parts (`from_buff_len - from_len_half`, `to_buff_len - to_len_half`)
/// and then of the second parts at those offsets seeded with it, and
/// keeps `result` where it equals `result2`, storing 0 otherwise; it returns
/// 0. The subtests `csum_diff_push`, `csum_diff_pull`, `csum_diff_diff`
/// and `csum_diff_edge` freeze the pairs (`to_buff_len`, `from_buff_len`)
/// of their four test cases, `_0` to `_3` in each row name, and state
/// `ASSERT_EQ(err, 0, "csum_diff_test load")` on `csum_diff_test__load`:
/// the kernel loads the program in the sixteen loads.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro compute_checksum($($name:ident($to_len:literal, $from_len:literal);)+) {
        $(
            #[inline(never)]
            fn $name(
                to_buff: &[u8; 512],
                from_buff: &[u8; 512],
                seed: &u16,
                result: &mut i16,) -> u64 {
                let to_buff_len: u32 = $to_len;
                let from_buff_len: u32 = $from_len;
                let to_len_half = to_buff_len / 2;
                let from_len_half = from_buff_len / 2;
                let result2 = low16(
                    bpf_csum_diff(
                        from_buff.as_ptr(),
                        u64::from(from_buff_len),
                        to_buff.as_ptr(),
                        u64::from(to_buff_len),
                        u64::from(u32::from(*seed)),
                    ).cast_signed()
                    .cast_unsigned(),
                )
                .cast_signed();
                *result = low16(
                    bpf_csum_diff(
                        from_buff.as_ptr(),
                        u64::from(from_buff_len - from_len_half),
                        to_buff.as_ptr(),
                        u64::from(to_buff_len - to_len_half),
                        u64::from(u32::from(*seed)),
                    ).cast_signed()
                    .cast_unsigned(),
                )
                .cast_signed();
                *result = low16(
                    bpf_csum_diff(
                        from_buff
                            .as_ptr()
                            .wrapping_add(offset(u64::from(from_buff_len - from_len_half))),
                        u64::from(from_len_half),
                        to_buff
                            .as_ptr()
                            .wrapping_add(offset(u64::from(to_buff_len - to_len_half))),
                        u64::from(to_len_half),
                        u64::from(i32::from(*result).cast_unsigned()),
                    ).cast_signed()
                    .cast_unsigned(),
                )
                .cast_signed();
                *result = if *result == result2 { *result } else { 0 };
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    compute_checksum!(
        csum_diff_push_0(8, 0);
        csum_diff_push_1(16, 0);
        csum_diff_push_2(15, 0);
        csum_diff_push_3(512, 0);
        csum_diff_pull_0(0, 8);
        csum_diff_pull_1(0, 16);
        csum_diff_pull_2(0, 15);
        csum_diff_pull_3(0, 512);
        csum_diff_diff_0(8, 8);
        csum_diff_diff_1(7, 7);
        csum_diff_diff_2(8, 8);
        csum_diff_diff_3(8, 8);
        csum_diff_edge_0(0, 0);
        csum_diff_edge_1(0, 0);
        csum_diff_edge_2(0, 0);
        csum_diff_edge_3(0, 512);
    );
};

/// `progs/test_snprintf.c:38`, `handler`: the `raw_tp/sys_enter` program
/// returns 0 where the low 32 bits of `bpf_get_current_pid_tgid()` differ
/// from the global `pid`, then writes nine formats through `BPF_SNPRINTF`,
/// each a `static const` format of `.rodata` handed to `bpf_snprintf` with
/// the frame `u64` array of its arguments and its size, storing each answer
/// into its global: `"%d %u %x %li %llu %lX"` over -8, 9, 150, -424242, 1337
/// and `0xDABBAD00` into the 64-byte `num_out`; `"%pi4 %pI6"` over the frame
/// arrays `ex_ipv4` (127.0.0.1) and `ex_ipv6` (`::1`) into `ip_out`; `"%ps
/// %pS %pB"` over the address of the `__ksym` `schedule` three times into
/// `sym_out`; `"%pK %px %p"` over 0, `0xFFFF00000ADD4E55` and
/// `0xFFFF00000ADD4E55` into `addr_out`; `"%s % 9c %+2c %-3c %04c %0c %+05s"`
/// over the `static const` strings `str1` and `longstr` and the characters
/// `'a'` to `'e'` into `str_out`; `"%%overflow"` into the 6-byte `over_out`;
/// `"%5d %0900000X"` over 4 and 4 into the 10-byte `pad_out`; `"simple
/// case"` with no argument into `noarg_out`; and `"only interested in length
/// %d"` over 60 into a null buffer of size 0; it returns 0.
/// `prog_tests/snprintf.c` states `ASSERT_OK_PTR(skel, "skel_open")` on
/// `test_snprintf__open_and_load`: the kernel loads the program.
const _: () = {
    static STR1: [u8; 5] = *b"str1\0";
    static LONGSTR: [u8; 8] = *b"longstr\0";
    static NUM_FMT: [u8; 22] = *b"%d %u %x %li %llu %lX\0";
    static IP_FMT: [u8; 10] = *b"%pi4 %pI6\0";
    static SYM_FMT: [u8; 12] = *b"%ps %pS %pB\0";
    static ADDR_FMT: [u8; 11] = *b"%pK %px %p\0";
    static STR_FMT: [u8; 33] = *b"%s % 9c %+2c %-3c %04c %0c %+05s\0";
    static OVER_FMT: [u8; 11] = *b"%%overflow\0";
    static PAD_FMT: [u8; 14] = *b"%5d %0900000X\0";
    static NOARG_FMT: [u8; 12] = *b"simple case\0";
    static NOBUF_FMT: [u8; 29] = *b"only interested in length %d\0";

    #[inline(never)]
    fn handler(
        pid: &u32,
        pid_tgid: u64,
        schedule: &u8,
        out: (&mut [u8; 64], &mut [u8; 64], &mut [u8; 64], &mut [u8; 64]),
        str_out: &mut [u8; 64],
        over_out: &mut [u8; 6],
        pad_out: &mut [u8; 10],
        noarg_out: &mut [u8; 64],
        rets: (&mut i64, &mut i64, &mut i64, &mut i64, &mut i64),
        over_ret: &mut i64,
        pad_ret: &mut i64,
        noarg_ret: &mut i64,
        nobuf_ret: &mut i64,
    ) -> u64 {
        let (num_out, ip_out, sym_out, addr_out) = out;
        let (num_ret, ip_ret, sym_ret, addr_ret, str_ret) = rets;
        let ex_ipv4: [u8; 4] = [127, 0, 0, 1];
        let ex_ipv6: [u8; 16] =
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        if low32(pid_tgid) != *pid {
            return 0;
        }
        let param: [u64; 6] = [
            i64::from(-8_i32).cast_unsigned(),
            9,
            150,
            i64::from(-424242_i32).cast_unsigned(),
            1337,
            0xDABBAD00,
        ];
        *num_ret = bpf_snprintf(
            num_out.as_mut_ptr(),
            64,
            NUM_FMT.as_ptr(),
            param.as_ptr(),
            48,
        )
        .cast_signed();
        let param: [u64; 2] =
            [address(ex_ipv4.as_ptr()), address(ex_ipv6.as_ptr())];
        *ip_ret = bpf_snprintf(
            ip_out.as_mut_ptr(),
            64,
            IP_FMT.as_ptr(),
            param.as_ptr(),
            16,
        )
        .cast_signed();
        let param: [u64; 3] =
            [address(schedule), address(schedule), address(schedule)];
        *sym_ret = bpf_snprintf(
            sym_out.as_mut_ptr(),
            64,
            SYM_FMT.as_ptr(),
            param.as_ptr(),
            24,
        )
        .cast_signed();
        let param: [u64; 3] = [0, 0xFFFF00000ADD4E55, 0xFFFF00000ADD4E55];
        *addr_ret = bpf_snprintf(
            addr_out.as_mut_ptr(),
            64,
            ADDR_FMT.as_ptr(),
            param.as_ptr(),
            24,
        )
        .cast_signed();
        let param: [u64; 7] = [
            address(STR1.as_ptr()),
            u64::from(b'a'),
            u64::from(b'b'),
            u64::from(b'c'),
            u64::from(b'd'),
            u64::from(b'e'),
            address(LONGSTR.as_ptr()),
        ];
        *str_ret = bpf_snprintf(
            str_out.as_mut_ptr(),
            64,
            STR_FMT.as_ptr(),
            param.as_ptr(),
            56,
        )
        .cast_signed();
        let param: [u64; 0] = [];
        *over_ret = bpf_snprintf(
            over_out.as_mut_ptr(),
            6,
            OVER_FMT.as_ptr(),
            param.as_ptr(),
            0,
        )
        .cast_signed();
        let param: [u64; 2] = [4, 4];
        *pad_ret = bpf_snprintf(
            pad_out.as_mut_ptr(),
            10,
            PAD_FMT.as_ptr(),
            param.as_ptr(),
            16,
        )
        .cast_signed();
        let param: [u64; 0] = [];
        *noarg_ret = bpf_snprintf(
            noarg_out.as_mut_ptr(),
            64,
            NOARG_FMT.as_ptr(),
            param.as_ptr(),
            0,
        )
        .cast_signed();
        let param: [u64; 1] = [60];
        *nobuf_ret = bpf_snprintf(
            ptr::null_mut(),
            0,
            NOBUF_FMT.as_ptr(),
            param.as_ptr(),
            8,
        )
        .cast_signed();
        0
    }

    holds!(handler      => [LinuxSafe, XDP]);
};

/// `progs/test_snprintf_single.c:11`, `handler`: the `raw_tp/sys_enter`
/// program hands the frozen 10-byte `.rodata` `fmt` to `bpf_snprintf` with a
/// null buffer of size 0 and the frame `unsigned long long arg = 42` of
/// `sizeof(arg)` (8) bytes, one argument, and returns 0. The subtest
/// `snprintf_negative` of `prog_tests/snprintf.c` writes the first
/// `MIN(strlen(fmt) + 1, 10)` bytes of each format into `fmt` before
/// `test_snprintf_single__load`; the kernel checks the format at the load
/// (`check_bpf_snprintf_call`, `bpf_bprintf_prepare`: "Invalid format
/// string", and "string is not zero-terminated" for ten bytes without a
/// zero), and the file states `ASSERT_OK` on `"valid %d"` and `"\x80"`
/// ("valid usage", "non ascii plain text") and `ASSERT_ERR` on
/// `"0123456789"` ("no terminating zero"), `"%d %d"` ("too many
/// specifiers"), `"%pi5"`, `"%a"`, `"%"`, `"%12345678"`, `"%--------"`,
/// `"%lc"`, `"%llc"` ("invalid specifier 1" to "7"), `"%\x80"` ("non ascii
/// in specifier"), `"\x1"` ("non printable character"), `"%p%"` and `"%s%"`
/// ("invalid specifier 8" and "9"): the kernel loads the two programs of
/// the `ASSERT_OK` rows and ends the fourteen others.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro handler($($line:literal, $name:ident, $fmt:expr;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                static FMT: [u8; 10] = $fmt;
                let arg: u64 = 42;
                bpf_snprintf(
                    ptr::null_mut(),
                    0,
                    FMT.as_ptr(),
                    ptr::from_ref(&arg),
                    8,
                );
                0
            }
        )+
    }

    handler! {
        106, snprintf_negative_valid_usage, *b"valid %d\0\0";
        117, snprintf_negative_non_ascii_plain_text, *b"\x80\0\0\0\0\0\0\0\0\0";
        108, snprintf_negative_no_terminating_zero, *b"0123456789";
        109, snprintf_negative_too_many_specifiers, *b"%d %d\0\0\0\0\0";
        110, snprintf_negative_invalid_specifier_1, *b"%pi5\0\0\0\0\0\0";
        111, snprintf_negative_invalid_specifier_2, *b"%a\0\0\0\0\0\0\0\0";
        112, snprintf_negative_invalid_specifier_3, *b"%\0\0\0\0\0\0\0\0\0";
        113, snprintf_negative_invalid_specifier_4, *b"%12345678\0";
        114, snprintf_negative_invalid_specifier_5, *b"%--------\0";
        115, snprintf_negative_invalid_specifier_6, *b"%lc\0\0\0\0\0\0\0";
        116, snprintf_negative_invalid_specifier_7, *b"%llc\0\0\0\0\0\0";
        118, snprintf_negative_non_ascii_in_specifier, *b"%\x80\0\0\0\0\0\0\0\0";
        119, snprintf_negative_non_printable_character, *b"\x01\0\0\0\0\0\0\0\0\0";
        120, snprintf_negative_invalid_specifier_8, *b"%p%\0\0\0\0\0\0\0";
        121, snprintf_negative_invalid_specifier_9, *b"%s%\0\0\0\0\0\0\0";
    }

    holds!(
        snprintf_negative_valid_usage,
        snprintf_negative_non_ascii_plain_text     => [LinuxSafe, XDP]
    );
    breaks!(
        snprintf_negative_no_terminating_zero,
        snprintf_negative_too_many_specifiers,
        snprintf_negative_invalid_specifier_1,
        snprintf_negative_invalid_specifier_2,
        snprintf_negative_invalid_specifier_3,
        snprintf_negative_invalid_specifier_4,
        snprintf_negative_invalid_specifier_5,
        snprintf_negative_invalid_specifier_6,
        snprintf_negative_invalid_specifier_7,
        snprintf_negative_non_ascii_in_specifier,
        snprintf_negative_non_printable_character,
        snprintf_negative_invalid_specifier_8,
        snprintf_negative_invalid_specifier_9     => [LinuxSafe, XDP]
    );
};

/// `progs/strncmp_test.c:23` to `:53`, `do_strncmp`,
/// `strncmp_bad_not_const_str_size`, `strncmp_bad_writable_target` and
/// `strncmp_bad_not_null_term_target`: each `tp/syscalls/sys_enter_nanosleep`
/// program stores into the global `cmp_ret` the answer of `bpf_strncmp` on
/// the 8-byte `.bss` `str`: `do_strncmp`, past the check of `target_pid`
/// against the upper half of `bpf_get_current_pid_tgid()`, of
/// `STRNCMP_STR_SZ` (8) bytes against the `.rodata` `target` ("EEEEEEE");
/// the second of the size the `.data` `no_const_str_size` holds, a value
/// the program may write (`R2 unbounded memory access, use 'var &= const'
/// or 'if (var < const)'`); the third against
/// the `.bss` `writable_target`, a writable map (`R3 does not point to a
/// readonly map'`); the fourth against the `.rodata` `no_str_target`
/// ("12345678", 8 bytes with no zero, `string is not zero-terminated`); each
/// returns 0. `prog_tests/test_strncmp.c` switches each program on alone and
/// states `ASSERT_EQ(err, 0, "strncmp_test load")` on the first and
/// `ASSERT_ERR(err, ...)` on the three others: the kernel loads the first
/// program and ends the others.
const _: () = {
    static TARGET: [u8; 8] = *b"EEEEEEE\0";
    static NO_STR_TARGET: [u8; 8] = *b"12345678";

    #[inline(never)]
    fn do_strncmp(
        str: &[u8; 8],
        cmp_ret: &mut i32,
        target_pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        if pid_tgid >> 32 != i64::from(*target_pid).cast_unsigned() {
            return 0;
        }
        *cmp_ret =
            low32(bpf_strncmp(str.as_ptr(), 8, TARGET.as_ptr())).cast_signed();
        0
    }

    #[inline(never)]
    fn strncmp_bad_not_const_str_size(
        str: &[u8; 8],
        cmp_ret: &mut i32,
        no_const_str_size: &u32,
    ) -> u64 {
        *cmp_ret = low32(
            bpf_strncmp(
                str.as_ptr(),
                u64::from(*no_const_str_size),
                TARGET.as_ptr(),
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn strncmp_bad_writable_target(
        str: &[u8; 8],
        cmp_ret: &mut i32,
        writable_target: &mut [u8; 8],
    ) -> u64 {
        *cmp_ret = low32(
            bpf_strncmp(str.as_ptr(), 8, writable_target.as_mut_ptr())
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn strncmp_bad_not_null_term_target(
        str: &[u8; 8],
        cmp_ret: &mut i32,
    ) -> u64 {
        *cmp_ret = low32(
            bpf_strncmp(str.as_ptr(), 8, NO_STR_TARGET.as_ptr())
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    holds!(do_strncmp      => [LinuxSafe, XDP]);
    breaks!(
        strncmp_bad_not_const_str_size,
        strncmp_bad_writable_target,
        strncmp_bad_not_null_term_target     => [LinuxSafe, XDP]
    );
};

/// `progs/fib_lookup.c:18` to `:76`, `fib_lookup`, `fib_lookup_xdp`,
/// `fib_lookup_redirect` and `xdp_count`: the `tc` program and the first
/// `xdp` program store into the global `fib_lookup_ret` the answer of
/// `bpf_fib_lookup` on their context, the 64-byte global `struct
/// bpf_fib_lookup` `fib_params` (`ifindex` 8) of `sizeof(fib_params)` bytes
/// and the global `lookup_flags`, and return `TC_ACT_SHOT` (2) and
/// `XDP_DROP` (1); `fib_lookup_redirect` copies `fib_params` into the frame
/// `params`, looks it up the same way, and at `BPF_FIB_LKUP_RET_SUCCESS` (0)
/// adds 1 to `redirected` and returns `bpf_redirect(params.ifindex, 0)`,
/// otherwise adds 1 to `passed` and returns `XDP_PASS` (2); `xdp_count`
/// returns `XDP_DROP` where the 14-byte Ethernet header ends past
/// `data_end` or its `h_proto` (12) differs from `bpf_htons(ETH_P_IP)`, or
/// where the 20-byte IPv4 header past it ends past `data_end` or its
/// `protocol` (23) differs from `IPPROTO_TCP` (6), and otherwise adds 1 to
/// `delivered` and returns `XDP_DROP`. `prog_tests/fib_lookup.c` states
/// `ASSERT_OK_PTR(skel, "skel open_and_load")` on
/// `fib_lookup__open_and_load`: the kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn xdp_count(packet: &[u8], delivered: &mut i32) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if data.wrapping_add(14) > data_end
            || load16(data, 12) != u64::from(0x0800_u16.swap_bytes())
        {
            return 1;
        }
        let iph = data.wrapping_add(14);
        if iph.wrapping_add(20) > data_end || load8(iph, 9) != 6 {
            return 1;
        }
        *delivered = delivered.wrapping_add(1);
        1
    }
    holds!(xdp_count      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/netns_cookie_prog.c:34`,
/// `prog_tests/netns_cookie.c`.
const _: () = {
    #[inline(never)]
    fn copy_two_scalar_values(
        output_first: &mut i32,
        output_second: &mut i32,
        scalars: &mut &[u64],
    ) -> u64 {
        *output_first = low32(next_scalar(scalars)).cast_signed();
        *output_second = low32(next_scalar(scalars)).cast_signed();
        0
    }

    #[inline(never)]
    fn copy_two_scalar_values_return_one(
        output_first: &mut i32,
        output_second: &mut i32,
        scalars: &mut &[u64],
    ) -> u64 {
        *output_first = low32(next_scalar(scalars)).cast_signed();
        *output_second = low32(next_scalar(scalars)).cast_signed();
        bounded(1, 0, 1)
    }

    holds!(
        copy_two_scalar_values,
        copy_two_scalar_values_return_one     => [LinuxSafe, XDP]
    );
};

/// `progs/strncmp_bench.c:8` to `:53` at the default `cmp_str_len` 32 of
/// `benchs/bench_strncmp.c`, the `.rodata` string `target` and the `.bss`
/// string `str` (`STRNCMP_STR_SZ` 4096 bytes each), the bench writing `'1' +
/// random() % 9` into each of the first 4095 bytes of `target` and a zero
/// into the last before the load, the bytes the frozen `.rodata` holds and
/// the static `TARGET` spells with `random()` at zero: `strncmp_no_helper`
/// compares the first `cmp_str_len + 1` bytes byte by byte
/// (`local_strncmp`, stopping at a difference or a NUL of `str`) and
/// `strncmp_helper` with `bpf_strncmp`, each adding 1 to `hits` where `str`
/// sorts first. `benchs/bench_strncmp.c` states `fprintf(stderr, "failed to
/// load skeleton\n")` and `exit(1)` past a failing `strncmp_bench__load`:
/// the kernel loads both programs.
const _: () = {
    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    const CMP_STR_LEN: u32 = 32;

    static TARGET: [u8; 4096] = {
        let mut target = [b'1'; 4096];
        target[4095] = 0;
        target
    };

    #[inline(always)]
    fn local_strncmp(s1: &[u8; 4096], sz: u32, s2: &[u8; 4096]) -> i32 {
        let mut ret: i32 = 0;
        let mut i: u32 = 0;
        while i < sz {
            let index = offset(u64::from(i));
            ret = i32::from(s1[index]).wrapping_sub(i32::from(s2[index]));
            if ret != 0 || s1[index] == 0 {
                break;
            }
            i += 1;
        }
        ret
    }

    #[inline(always)]
    fn add_one(hits: &mut i64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(ptr::from_mut(hits)) }
            .fetch_add(1, Relaxed);
    }

    #[inline(never)]
    fn strncmp_no_helper(str: &[u8; 4096], hits: &mut i64) -> u64 {
        if local_strncmp(str, CMP_STR_LEN + 1, &TARGET) < 0 {
            add_one(hits);
        }
        0
    }

    #[inline(never)]
    fn strncmp_helper(str: &[u8; 4096], hits: &mut i64) -> u64 {
        if bpf_strncmp(
            str.as_ptr(),
            u64::from(CMP_STR_LEN + 1),
            TARGET.as_ptr(),
        )
        .cast_signed()
            < 0
        {
            add_one(hits);
        }
        0
    }

    holds!(strncmp_helper      => [LinuxSafe, XDP]);
    holds!(strncmp_no_helper      => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/helpers/call.data`, `call-memfrob.data`, `call-save.data`
/// and `extensions/call_unwind.data`: `mov %r1, 1` to `mov %r5, 5; call 0`,
/// `gather_bytes` of the five bytes (`-- result 0x0102030405`); `mov %r6,
/// %r1; add %r1, 2; mov %r2, 4; call 1; ldxdw %r0, [%r6]; be64 %r0` over the
/// 8 bytes `01` to `08` of `-- mem`, `memfrob` on bytes 2 to 5 (`-- result
/// 0x102292e2f2c0708`); `r6` to `r9` set to `0x0001`, `0x0020`, `0x0300` and
/// `0x4000`, then helpers 1, 0, 2 and 3 each called with 1 in the argument
/// registers it rewrites (`r1` still the memory for `memfrob`), and the `or`
/// of `r6` to `r9` checked against `0x4321` after each (`-- result 0x4321`,
/// the four registers the calls keep); and `mov %r1, 0; call 5; mov %r0, 2`,
/// `unwind` answering 0, which ends the run with `r0` at 0 (`-- result 0x0`):
/// uBPF loads the four programs.
const _: () = {
    #[inline(never)]
    fn call() -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        gather_bytes(r1, r2, r3, r4, r5)
    }

    #[inline(never)]
    fn call_memfrob(mem: &mut [u8; 8]) -> u64 {
        let r6 = mem.as_mut_ptr();
        let mut r1 = r6;
        r1 = r1.wrapping_add(2);
        let r2: u64 = 4;
        memfrob(r1, r2);
        let mut r0 = load64(r6, 0);
        r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn call_save(mem: &mut [u8; 8]) -> u64 {
        let r6: u64 = 0x0001;
        let r7: u64 = 0x0020;
        let r8: u64 = 0x0300;
        let r9: u64 = 0x4000;
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x0001;
        memfrob(r1, r2);
        let r0 = r6 | r7 | r8 | r9;
        if r0 != 0x4321 {
            return r0;
        }
        gather_bytes(0x0001, 0x0001, 0x0001, 0x0001, 0x0001);
        let r0 = r6 | r7 | r8 | r9;
        if r0 != 0x4321 {
            return r0;
        }
        trash_registers();
        let r0 = r6 | r7 | r8 | r9;
        if r0 != 0x4321 {
            return r0;
        }
        sqrti(0x0001);
        r6 | r7 | r8 | r9
    }

    #[inline(never)]
    fn call_unwind() -> u64 {
        let r1: u64 = 0;
        let r0 = unwind(r1);
        if r0 == 0 {
            return r0;
        }
        2
    }

    holds!(call, call_memfrob, call_save, call_unwind      => [EBPF]);
};

/// Scalar and memory operations from `prog_tests/test_sysctl.c:858`.
const _: () = {
    const EINVAL: i32 = 22;
    const ERANGE: i32 = 34;

    #[rustc_macro_transparency = "semiopaque"]
    macro parsed($(
        $name:ident: $store:ident($word:literal), $len:literal, $flags:literal,
            $helper:ident => $ret:literal, $res:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let mut frame = MaybeUninit::<[u8; 16]>::uninit();
                let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
                let mut r7 = r10.wrapping_offset(-8);
                let r0 = i64::from(u32::from_be($word).cast_signed())
                    .cast_unsigned();
                $store(r7, 0, r0);
                let r1 = r7;
                let r2: u64 = $len;
                let r3: u64 = $flags;
                r7 = r7.wrapping_offset(-8);
                store64(r7, 0, r0);
                let r4 = r7;
                let mut r0 = $helper(r1, r2, r3, r4.cast());
                'insn17: {
                    'insn16: {
                        if r0 != $ret {
                            break 'insn16;
                        }
                        let r9 = load64(r7, 0);
                        if r9 != $res {
                            break 'insn16;
                        }
                        r0 = 1;
                        break 'insn17;
                    }
                    r0 = 0;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    parsed! {
        parse_strtoul_one_number_string:
            store32(0x36303000), 4, 0, bpf_strtoul => 3, 600;
        parse_strtoul_supported_base_ok:
            store32(0x30373700), 4, 8, bpf_strtoul => 3, 63;
        parse_strtol_negative_number_ok:
            store32(0x0a2d3600), 4, 10, bpf_strtol
                => 3, i64::from(-6_i32).cast_unsigned();
        parse_strtol_hex_number_ok:
            store32(0x30786665), 4, 0, bpf_strtol => 4, 254;
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro einval($(
        $name:ident: $word:literal, $flags:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let mut frame = MaybeUninit::<[u8; 16]>::uninit();
                let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
                let mut r7 = r10.wrapping_offset(-8);
                let r0 = i64::from(u32::from_be($word).cast_signed())
                    .cast_unsigned();
                store64(r7, 0, r0);
                let r1 = r7;
                let r2: u64 = 4;
                let r3: u64 = $flags;
                r7 = r7.wrapping_offset(-8);
                store64(r7, 0, r0);
                let r4 = r7;
                let mut r0 = bpf_strtoul(r1, r2, r3, r4.cast());
                'insn15: {
                    'insn14: {
                        if r0 != i64::from(-EINVAL).cast_unsigned() {
                            break 'insn14;
                        }
                        r0 = 1;
                        break 'insn15;
                    }
                    r0 = 0;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    einval! {
        parse_strtoul_unsupported_base_einval: 0x36303000, 3;
        parse_strtoul_buf_with_spaces_only_einval: 0x0d0c0a09, 0;
        parse_strtoul_negative_number_einval: 0x0a2d3600, 0;
    }

    #[inline(never)]
    fn parse_strtoul_multi_number_string() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-8);
        let r0 = u64::from_be(0x3630302036303200);
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 8;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store64(r7, 0, r0);
        let r4 = r7;
        let mut r0 = bpf_strtoul(r1, r2, r3, r4.cast());
        'insn32: {
            'insn31: {
                if r0 != 3 {
                    break 'insn31;
                }
                let r9 = load64(r7, 0);
                if r9 != 600 {
                    break 'insn31;
                }
                r7 = r10.wrapping_offset(-8);
                r7 = r7.wrapping_add(offset(r0));
                let r1 = r7;
                let mut r2: u64 = 8;
                r2 = r2.wrapping_sub(r0);
                let r3: u64 = 0;
                r7 = r10.wrapping_offset(-16);
                let r4 = r7;
                r0 = bpf_strtoul(r1, r2, r3, r4.cast());
                if r0 != 4 {
                    break 'insn31;
                }
                let r9 = load64(r7, 0);
                if r9 != 602 {
                    break 'insn31;
                }
                r0 = 1;
                break 'insn32;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn parse_strtoul_buf_len_0_reject() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-8);
        let r0 =
            i64::from(u32::from_be(0x36303000).cast_signed()).cast_unsigned();
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 0;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store64(r7, 0, r0);
        let r4 = r7;
        bpf_strtoul(r1, r2, r3, r4.cast());
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn parse_strtol_max_long() -> u64 {
        let mut frame = MaybeUninit::<[u8; 32]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(32);
        let mut r7 = r10.wrapping_offset(-24);
        let r0 = u64::from_be(0x3932323333373230);
        store64(r7, 0, r0);
        let r0 = u64::from_be(0x3336383534373735);
        store64(r7, 8, r0);
        let r0 = u64::from_be(0x3830370000000000);
        store64(r7, 16, r0);
        let r1 = r7;
        let r2: u64 = 19;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store64(r7, 0, r0);
        let r4 = r7;
        let mut r0 = bpf_strtol(r1, r2, r3, r4.cast());
        'insn26: {
            'insn25: {
                if r0 != 19 {
                    break 'insn25;
                }
                let r8: u64 = 0x7fffffffffffffff;
                let r9 = load64(r7, 0);
                if r8 != r9 {
                    break 'insn25;
                }
                r0 = 1;
                break 'insn26;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn parse_strtol_overflow_erange() -> u64 {
        let mut frame = MaybeUninit::<[u8; 32]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(32);
        let mut r7 = r10.wrapping_offset(-24);
        let r0 = u64::from_be(0x3932323333373230);
        store64(r7, 0, r0);
        let r0 = u64::from_be(0x3336383534373735);
        store64(r7, 8, r0);
        let r0 = u64::from_be(0x3830380000000000);
        store64(r7, 16, r0);
        let r1 = r7;
        let r2: u64 = 19;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store64(r7, 0, r0);
        let r4 = r7;
        let mut r0 = bpf_strtol(r1, r2, r3, r4.cast());
        'insn22: {
            'insn21: {
                if r0 != i64::from(-ERANGE).cast_unsigned() {
                    break 'insn21;
                }
                r0 = 1;
                break 'insn22;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    holds!(
        parse_strtoul_one_number_string,
        parse_strtoul_multi_number_string,
        parse_strtoul_supported_base_ok,
        parse_strtoul_unsupported_base_einval,
        parse_strtoul_buf_with_spaces_only_einval,
        parse_strtoul_negative_number_einval,
        parse_strtol_negative_number_ok,
        parse_strtol_hex_number_ok,
        parse_strtol_max_long,
        parse_strtol_overflow_erange    => [LinuxSafe, XDP]
    );
    breaks!(
        parse_strtoul_buf_len_0_reject    => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/string_kfuncs_success.c:13`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro strings($($name:ident($s:ident) $call:expr;)+) {
        $(
            #[inline(never)]
            fn $name(
                $s: &[u8; 12],) -> u64 {

                i64::from($call).cast_unsigned()
            }
        )+
    }

    strings!(
        test_strcmp_eq(s) low32(bpf_strcmp(s.as_ptr(), b"hello world\0".as_ptr())).cast_signed();
        test_strcmp_neq(s) low32(bpf_strcmp(s.as_ptr(), b"hello\0".as_ptr())).cast_signed();
        test_strcasecmp_eq1(s) low32(bpf_strcasecmp(s.as_ptr(), b"hello world\0".as_ptr())).cast_signed();
        test_strcasecmp_eq2(s) low32(bpf_strcasecmp(s.as_ptr(), b"HELLO WORLD\0".as_ptr())).cast_signed();
        test_strcasecmp_eq3(s) low32(bpf_strcasecmp(s.as_ptr(), b"HELLO world\0".as_ptr())).cast_signed();
        test_strcasecmp_neq1(s) low32(bpf_strcasecmp(s.as_ptr(), b"hello\0".as_ptr())).cast_signed();
        test_strcasecmp_neq2(s) low32(bpf_strcasecmp(s.as_ptr(), b"HELLO\0".as_ptr())).cast_signed();
        test_strncasecmp_eq1(s) low32(bpf_strncasecmp(s.as_ptr(), b"hello world\0".as_ptr(), 11)).cast_signed();
        test_strncasecmp_eq2(s) low32(bpf_strncasecmp(s.as_ptr(), b"HELLO WORLD\0".as_ptr(), 11)).cast_signed();
        test_strncasecmp_eq3(s) low32(bpf_strncasecmp(s.as_ptr(), b"HELLO world\0".as_ptr(), 11)).cast_signed();
        test_strncasecmp_eq4(s) low32(bpf_strncasecmp(s.as_ptr(), b"hello\0".as_ptr(), 5)).cast_signed();
        test_strncasecmp_eq5(s) low32(bpf_strncasecmp(s.as_ptr(), b"hello world!\0".as_ptr(), 11)).cast_signed();
        test_strncasecmp_neq1(s) low32(bpf_strncasecmp(s.as_ptr(), b"hello!\0".as_ptr(), 6)).cast_signed();
        test_strncasecmp_neq2(s) low32(bpf_strncasecmp(s.as_ptr(), b"abc\0".as_ptr(), 3)).cast_signed();
        test_strchr_found(s) low32(bpf_strchr(s.as_ptr(), u64::from(b'e'))).cast_signed();
        test_strchr_null(s) low32(bpf_strchr(s.as_ptr(), u64::from(b'\0'))).cast_signed();
        test_strchr_notfound(s) low32(bpf_strchr(s.as_ptr(), u64::from(b'x'))).cast_signed();
        test_strchrnul_found(s) low32(bpf_strchrnul(s.as_ptr(), u64::from(b'e'))).cast_signed();
        test_strchrnul_notfound(s) low32(bpf_strchrnul(s.as_ptr(), u64::from(b'x'))).cast_signed();
        test_strnchr_found(s) low32(bpf_strnchr(s.as_ptr(), 5, u64::from(b'e'))).cast_signed();
        test_strnchr_null(s) low32(bpf_strnchr(s.as_ptr(), 12, u64::from(b'\0'))).cast_signed();
        test_strnchr_notfound(s) low32(bpf_strnchr(s.as_ptr(), 5, u64::from(b'w'))).cast_signed();
        test_strrchr_found(s) low32(bpf_strrchr(s.as_ptr(), i64::from(i32::from(b'l')).cast_unsigned())).cast_signed();
        test_strrchr_null(s) low32(bpf_strrchr(s.as_ptr(), i64::from(i32::from(b'\0')).cast_unsigned())).cast_signed();
        test_strrchr_notfound(s) low32(bpf_strrchr(s.as_ptr(), i64::from(i32::from(b'x')).cast_unsigned())).cast_signed();
        test_strlen(s) low32(bpf_strlen(s.as_ptr())).cast_signed();
        test_strnlen(s) low32(bpf_strnlen(s.as_ptr(), 12)).cast_signed();
        test_strspn(s) low32(bpf_strspn(s.as_ptr(), b"ehlo\0".as_ptr())).cast_signed();
        test_strcspn(s) low32(bpf_strcspn(s.as_ptr(), b"lo\0".as_ptr())).cast_signed();
        test_strstr_found(s) low32(bpf_strstr(s.as_ptr(), b"world\0".as_ptr())).cast_signed();
        test_strcasestr_found(s) low32(bpf_strcasestr(s.as_ptr(), b"woRLD\0".as_ptr())).cast_signed();
        test_strstr_notfound(s) low32(bpf_strstr(s.as_ptr(), b"hi\0".as_ptr())).cast_signed();
        test_strcasestr_notfound(s) low32(bpf_strcasestr(s.as_ptr(), b"hi\0".as_ptr())).cast_signed();
        test_strstr_empty(s) low32(bpf_strstr(s.as_ptr(), b"\0".as_ptr())).cast_signed();
        test_strcasestr_empty(s) low32(bpf_strcasestr(s.as_ptr(), b"\0".as_ptr())).cast_signed();
        test_strnstr_found1(_s) low32(bpf_strnstr(b"\0".as_ptr(), b"\0".as_ptr(), 0)).cast_signed();
        test_strnstr_found2(s) low32(bpf_strnstr(s.as_ptr(), b"hello\0".as_ptr(), 5)).cast_signed();
        test_strnstr_found3(s) low32(bpf_strnstr(s.as_ptr(), b"hello\0".as_ptr(), 6)).cast_signed();
        test_strnstr_notfound1(s) low32(bpf_strnstr(s.as_ptr(), b"hi\0".as_ptr(), 10)).cast_signed();
        test_strnstr_notfound2(s) low32(bpf_strnstr(s.as_ptr(), b"hello\0".as_ptr(), 4)).cast_signed();
        test_strnstr_notfound3(_s) low32(bpf_strnstr(b"\0".as_ptr(), b"a\0".as_ptr(), 0)).cast_signed();
        test_strnstr_empty(s) low32(bpf_strnstr(s.as_ptr(), b"\0".as_ptr(), 1)).cast_signed();
        test_strncasestr_found1(_s) low32(bpf_strncasestr(b"\0".as_ptr(), b"\0".as_ptr(), 0)).cast_signed();
        test_strncasestr_found2(s) low32(bpf_strncasestr(s.as_ptr(), b"heLLO\0".as_ptr(), 5)).cast_signed();
        test_strncasestr_found3(s) low32(bpf_strncasestr(s.as_ptr(), b"heLLO\0".as_ptr(), 6)).cast_signed();
        test_strncasestr_notfound1(s) low32(bpf_strncasestr(s.as_ptr(), b"hi\0".as_ptr(), 10)).cast_signed();
        test_strncasestr_notfound2(s) low32(bpf_strncasestr(s.as_ptr(), b"hello\0".as_ptr(), 4)).cast_signed();
        test_strncasestr_notfound3(_s) low32(bpf_strncasestr(b"\0".as_ptr(), b"a\0".as_ptr(), 0)).cast_signed();
        test_strncasestr_empty(s) low32(bpf_strncasestr(s.as_ptr(), b"\0".as_ptr(), 1)).cast_signed();
    );

    holds!(
        test_strchr_found,
        test_strchr_null,
        test_strchr_notfound,
        test_strchrnul_found,
        test_strchrnul_notfound,
        test_strnchr_found,
        test_strnchr_null,
        test_strnchr_notfound,
        test_strrchr_found,
        test_strrchr_null,
        test_strrchr_notfound,
        test_strlen,
        test_strnlen    => [LinuxSafe, XDP]
    );
    holds!(
        test_strcmp_eq,
        test_strcmp_neq,
        test_strcasecmp_eq1,
        test_strcasecmp_eq2,
        test_strcasecmp_eq3,
        test_strcasecmp_neq1,
        test_strcasecmp_neq2,
        test_strncasecmp_eq1,
        test_strncasecmp_eq2,
        test_strncasecmp_eq3,
        test_strncasecmp_eq4,
        test_strncasecmp_eq5,
        test_strncasecmp_neq1,
        test_strncasecmp_neq2,
        test_strspn,
        test_strcspn,
        test_strstr_found,
        test_strcasestr_found,
        test_strstr_notfound,
        test_strcasestr_notfound,
        test_strstr_empty,
        test_strcasestr_empty,
        test_strnstr_found1,
        test_strnstr_found2,
        test_strnstr_found3,
        test_strnstr_notfound1,
        test_strnstr_notfound2,
        test_strnstr_notfound3,
        test_strnstr_empty,
        test_strncasestr_found1,
        test_strncasestr_found2,
        test_strncasestr_found3,
        test_strncasestr_notfound1,
        test_strncasestr_notfound2,
        test_strncasestr_notfound3,
        test_strncasestr_empty    => [LinuxSafe, XDP]
    );
};
