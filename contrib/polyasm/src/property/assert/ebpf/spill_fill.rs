//! Spills and fills: a register the program stores into a frame slot and
//! loads back, the type and range the kernel keeps for the slot at each
//! width, the identity it links between the register and its fill, the
//! zero bytes it tracks, the slots a narrow store corrupts, and the
//! encodings of the store and load instructions themselves.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_spill_fill.c`: `check_valid_spill_fill`,
//!   `valid_spill_fill_skb_mark`, `spill_fill_ptr_to_mem`,
//!   `with_invalid_reg_offset_0`, `check_corrupted_spill_fill`,
//!   `check_corrupted_spill_fill_lsb`, `check_corrupted_spill_fill_msb`,
//!   `scalar_offset_to_skb_data_1`, `uninit_u32_from_the_stack`,
//!   `u16_offset_to_skb_data`, `u64_offset_to_skb_data`,
//!   `_6_offset_to_skb_data`, `addr_offset_to_skb_data`,
//!   `scalar_offset_to_skb_data_2`, `and_then_at_fp_8`,
//!   `spill_32bit_of_64bit_fail`, `spill_16bit_of_32bit_fail`,
//!   `spill_subregs_preserve_stack_zero`, `partial_stack_load_preserves_zeros`,
//!   `partial_stack_load_preserves_partial_zeros`,
//!   `stack_load_preserves_mixed_zero_and_zero_spill`,
//!   `stack_load_preserves_const_precision`,
//!   `stack_load_preserves_const_precision_subreg`, `spill_32bit_range_track`,
//!   `spill_64bit_of_64bit_ok`, `spill_32bit_of_32bit_ok`,
//!   `spill_16bit_of_16bit_ok`, `spill_8bit_of_8bit_ok`, `spill_unbounded`,
//!   `fill_32bit_after_spill_64bit`,
//!   `fill_32bit_after_spill_64bit_preserve_id`,
//!   `fill_32bit_after_spill_64bit_clear_id`,
//!   `old_imprecise_scalar_vs_cur_stack_misc`,
//!   `old_precise_scalar_vs_cur_stack_misc`, `old_stack_misc_vs_cur_scalar`,
//!   `old_stack_misc_vs_cur_ctx_ptr`, `stack_noperfmon_reject_invalid_read`,
//!   `stack_noperfmon_spill_32bit_onto_64bit_slot`,
//!   `old_imprecise_scalar32_vs_cur_stack_misc`,
//!   `var_off_write_over_scalar_spill`,
//!   `partial_fill_from_cleaned_pointer_spill`,
//!   `imprecise_scalar_spill_half_dead`, `spill_fill_ptr_to_tp_buffer`,
//!   `spill_fill_const_ptr_to_dynptr` with its local function
//!   `spill_fill_dynptr_subprog`.
//! - `progs/verifier_value_adj_spill.c`:
//!   `is_preserved_across_register_spilling`, `is_marked_on_register_spilling`.
//! - `progs/verifier_unpriv_perf.c`: `fill_of_different_pointers_ldx`.
//! - `verifier/bpf_st_mem.c`: "BPF_ST_MEM stack imm non-zero", "BPF_ST_MEM
//!   stack imm zero", "BPF_ST_MEM stack imm zero, variable offset", "BPF_ST_MEM
//!   stack imm sign".
//! - `verifier/basic_stx_ldx.c`: "invalid src register in STX", "invalid dst
//!   register in STX", "invalid dst register in ST", "invalid src register in
//!   LDX", "invalid dst register in LDX".

use core::mem::MaybeUninit;

use super::*;

/// `progs/verifier_spill_fill.c:14`, `check_valid_spill_fill` ("check valid
/// spill/fill"): the context pointer `r1` spilled into `r10 - 8` fills back
/// into `r2` as the same pointer, and `exit` returns it. `__success
/// __failure_unpriv __msg_unpriv("R0 leaks addr") __retval(POINTER_VALUE)`:
/// the kernel ends the load for the unprivileged loader.
///
/// The unprivileged loader reads as `check_valid_spill_fill_unprivileged`: the
/// kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn check_valid_spill_fill(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let slot = context;
        let r2 = slot;
        let r0 = r2;
        address(r0)
    }

    #[inline(never)]
    fn check_valid_spill_fill_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let slot = context;
        let r2 = slot;
        let r0 = r2;
        address(r0)
    }

    pending!(check_valid_spill_fill => [LinuxSafe, XDP]);
    breaks!(check_valid_spill_fill_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:32`, `valid_spill_fill_skb_mark` ("check
/// valid spill/fill, skb mark"): the context pointer spilled into `r10 - 8`
/// fills back into `r0`, which reads `skb->mark`. `__success
/// __success_unpriv __retval(0)`: the kernel loads the program for both
/// loaders.
///
/// The unprivileged loader reads as `valid_spill_fill_skb_mark_unprivileged`:
/// the kernel loads the program for it.
const _: () = {
    #[inline(never)]
    fn valid_spill_fill_skb_mark(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mark: u32,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let slot = r6;
        let _r0 = slot;
        u64::from(mark)
    }

    #[inline(never)]
    fn valid_spill_fill_skb_mark_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mark: u32,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let slot = r6;
        let _r0 = slot;
        u64::from(mark)
    }

    holds!(
        valid_spill_fill_skb_mark,
        valid_spill_fill_skb_mark_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:48` and `:85`, `spill_fill_ptr_to_mem`
/// ("check valid spill/fill, ptr to mem") and `with_invalid_reg_offset_0`
/// ("check with invalid reg offset 0"): `bpf_ringbuf_reserve` answers 8
/// bytes of the 4096-byte ring buffer or null. The first program spills
/// the pointer past its null check into `r10 - 8`, fills it into `r7`,
/// stores 0 through it and submits it; the second moves `r0` by 1 before
/// the null check. `__success __success_unpriv __retval(0)` and `__failure
/// __msg("R0 pointer arithmetic on ringbuf_mem_or_null prohibited")
/// __failure_unpriv`: the kernel loads the first program and ends the load
/// of the second.
///
/// The unprivileged loader reads as `spill_fill_ptr_to_mem_unprivileged` and
/// `with_invalid_reg_offset_0_unprivileged`: the kernel loads
/// `spill_fill_ptr_to_mem` and ends `with_invalid_reg_offset_0` for it.
const _: () = {
    static MAP_RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn spill_fill_ptr_to_mem(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_ringbuf = &raw const MAP_RINGBUF;
        let _key: u64 = 0;
        let r0 = bpf_ringbuf_reserve(map_ringbuf, 8, 0);
        let r6 = r0;
        if !r0.is_null() {
            let slot = r6;
            let r7 = slot;
            store64(r7, 0, 0);
            bpf_ringbuf_submit(r7, 0);
        }
        0
    }

    #[inline(never)]
    fn spill_fill_ptr_to_mem_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_ringbuf = &raw const MAP_RINGBUF;
        let _key: u64 = 0;
        let r0 = bpf_ringbuf_reserve(map_ringbuf, 8, 0);
        let r6 = r0;
        if !r0.is_null() {
            let slot = r6;
            let r7 = slot;
            store64(r7, 0, 0);
            bpf_ringbuf_submit(r7, 0);
        }
        0
    }

    #[inline(never)]
    fn with_invalid_reg_offset_0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_ringbuf = &raw const MAP_RINGBUF;
        let _key: u64 = 0;
        let mut r0 = bpf_ringbuf_reserve(map_ringbuf, 8, 0);
        let r6 = r0;
        r0 = r0.wrapping_add(1);
        if !r0.is_null() {
            store32(r6, 0, 0);
            bpf_ringbuf_submit(r6, 0);
        }
        0
    }

    #[inline(never)]
    fn with_invalid_reg_offset_0_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_ringbuf = &raw const MAP_RINGBUF;
        let _key: u64 = 0;
        let mut r0 = bpf_ringbuf_reserve(map_ringbuf, 8, 0);
        let r6 = r0;
        r0 = r0.wrapping_add(1);
        if !r0.is_null() {
            store32(r6, 0, 0);
            bpf_ringbuf_submit(r6, 0);
        }
        0
    }

    pending!(
        spill_fill_ptr_to_mem,
        spill_fill_ptr_to_mem_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        with_invalid_reg_offset_0,
        with_invalid_reg_offset_0_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:121`, `check_corrupted_spill_fill` ("check
/// corrupted spill/fill"): the byte `0x23` overwrites `r10 - 7` of the
/// spilled context pointer, so the fill answers a scalar, and the load
/// `r0 = *(u64 *)(r0 + 8)` goes through it. `__failure __msg("R0 invalid
/// mem access 'scalar'") __msg_unpriv("attempt to corrupt spilled")
/// __flag(BPF_F_ANY_ALIGNMENT)`: the kernel ends the load for both loaders.
///
/// The unprivileged loader reads as `check_corrupted_spill_fill_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn check_corrupted_spill_fill(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        let r0: u64 = 0x23;
        store8(r10, -7, r0);
        let _r0 = load64(r10, -8);
        ended()
    }

    #[inline(never)]
    fn check_corrupted_spill_fill_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        let r0: u64 = 0x23;
        store8(r10, -7, r0);
        let _r0 = load64(r10, -8);
        ended()
    }

    breaks!(
        check_corrupted_spill_fill,
        check_corrupted_spill_fill_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:144` and `:159`,
/// `check_corrupted_spill_fill_lsb` ("check corrupted spill/fill, LSB") and
/// `check_corrupted_spill_fill_msb` ("... MSB"): `0xcafe` overwrites the
/// low 2 bytes (`*(u16 *)(r10 - 8)`) or `0x12345678` the high 4 bytes
/// (`*(u32 *)(r10 - 4)`) of the spilled context pointer, and `exit` returns
/// the fill. `__success __failure_unpriv __msg_unpriv("attempt to corrupt
/// spilled") __retval(POINTER_VALUE)`: the kernel ends both loads for the
/// unprivileged loader.
///
/// The unprivileged loader reads as
/// `check_corrupted_spill_fill_lsb_unprivileged` and
/// `check_corrupted_spill_fill_msb_unprivileged`: the kernel ends both loads
/// for it.
const _: () = {
    #[inline(never)]
    fn check_corrupted_spill_fill_lsb(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        let r0: u64 = 0xcafe;
        store16(r10, -8, r0);
        load64(r10, -8)
    }

    #[inline(never)]
    fn check_corrupted_spill_fill_lsb_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        let r0: u64 = 0xcafe;
        store16(r10, -8, r0);
        load64(r10, -8)
    }

    #[inline(never)]
    fn check_corrupted_spill_fill_msb(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        let r0: u64 = 0x12345678;
        store32(r10, -4, r0);
        load64(r10, -8)
    }

    #[inline(never)]
    fn check_corrupted_spill_fill_msb_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        let r0: u64 = 0x12345678;
        store32(r10, -4, r0);
        load64(r10, -8)
    }

    pending!(
        check_corrupted_spill_fill_lsb,
        check_corrupted_spill_fill_msb,
        => [LinuxSafe, XDP]
    );
    breaks!(
        check_corrupted_spill_fill_lsb_unprivileged,
        check_corrupted_spill_fill_msb_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:174`, `scalar_offset_to_skb_data_1` ("Spill
/// and refill a u32 const scalar.  Offset to skb->data"): `w4 = 20` spilled
/// as 4 bytes into `r10 - 8` fills back as 20, so `r0 = r2 + r4` checked
/// against `data_end` opens 20 bytes of the packet to the 4-byte load at
/// `r2 + 0`. `SEC("tc") __success __retval(0)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn scalar_offset_to_skb_data_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        let r4 = load32(r10, -8);
        let r0 = offset(r4);
        if r0 <= r3 {
            let _r0 = load32(r2, 0);
        }
        0
    }

    pending!(scalar_offset_to_skb_data_1 => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:200`, `uninit_u32_from_the_stack` ("Spill a
/// u32 const, refill from another half of the uninit u32 from the stack"):
/// `w4 = 20` fills `r10 - 8` to `r10 - 5`, and the 4-byte load at `r10 - 4`
/// reads the unwritten half. `__success __failure_unpriv
/// __msg_unpriv("invalid read from stack off -4+0 size 4") __retval(0)`: the
/// kernel ends the load for the unprivileged loader.
///
/// The unprivileged loader reads as `uninit_u32_from_the_stack_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn uninit_u32_from_the_stack(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        let _r4 = load32(r10, -4);
        0
    }

    #[inline(never)]
    fn uninit_u32_from_the_stack_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        let _r4 = load32(r10, -4);
        0
    }

    holds!(uninit_u32_from_the_stack => [LinuxSafe, XDP]);
    breaks!(uninit_u32_from_the_stack_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:218` to `:335`, the narrow and wide fills
/// of 4-byte spills that move `skb->data` ("Spill a u32 const scalar.
/// Refill as u16.  Offset to skb->data", "Spill u32 const scalars.  Refill
/// as u64. ...", "Spill a u32 const scalar.  Refill as u16 from MSB. ...",
/// "Spill and refill a u32 const scalar at non 8byte aligned stack addr.
/// ..."): the 2-byte fill at `r10 - 8` keeps 20; the 8-byte fill of the two
/// 4-byte spills of 0 and 20, the 2-byte fill of the high half at `r10 - 6`
/// and the 4-byte fill at `r10 - 4` give the kernel a scalar it bounds
/// only by its width (`R4=` unbounded, `umax=65535`, `umax=U32_MAX`), so
/// the load at `r2 + 0` stays outside the range the comparison opens.
/// `SEC("tc") __success __retval(0)` for the first, `__failure
/// __msg("math between pkt pointer and register with unbounded min value
/// is not allowed")` for the second and `__failure __msg("invalid access to
/// packet")` for the third and fourth: the kernel loads the first program
/// and ends the load of the other three.
const _: () = {
    #[inline(never)]
    fn u16_offset_to_skb_data(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        let r4 = load16(r10, -8);
        let r0 = offset(r4);
        if r0 <= r3 {
            let _r0 = load32(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn u64_offset_to_skb_data(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6 = u64::from(0_u32);
        let r7 = u64::from(20_u32);
        store32(r10, -4, r6);
        store32(r10, -8, r7);
        let r4 = load64(r10, -8);
        let r0 = offset(r4);
        if r0 <= r3 {
            let _r0 = load32(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn _6_offset_to_skb_data(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        let r4 = load16(r10, -6);
        let r0 = offset(r4);
        if r0 <= r3 {
            let _r0 = load32(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn addr_offset_to_skb_data(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r4 = u64::from(20_u32);
        store32(r10, -8, r4);
        store32(r10, -4, r4);
        let r4 = load32(r10, -4);
        let r0 = offset(r4);
        if r0 <= r3 {
            let _r0 = load32(r2, 0);
        }
        0
    }

    pending!(u16_offset_to_skb_data => [LinuxSafe, XDP]);
    breaks!(
        u64_offset_to_skb_data,
        _6_offset_to_skb_data,
        addr_offset_to_skb_data,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:335`, `scalar_offset_to_skb_data_2` ("Spill
/// and refill a umax=40 bounded scalar.  Offset to skb->data"): `skb->tstamp`
/// at most 40 spilled as 4 bytes fills back with `umax=40`, moves `r2`, and
/// `r2 + 20` checked against `data_end` opens 20 bytes past the moved
/// pointer to the 4-byte load at `r0 + 0`. `SEC("tc") __success
/// __retval(0)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn scalar_offset_to_skb_data_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        tstamp: u64,
    ) -> u64 {
        let mut r2 = packet.as_ptr();
        let r3 = packet.len();
        let r4 = tstamp;
        if r4 > 40 {
            return 0;
        }
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -8, r4);
        let r4 = load32(r10, -8);
        r2 = r2.wrapping_add(offset(r4));
        let r0 = r2;
        if offset(r4).wrapping_add(20) <= r3 {
            let _r0 = load32(r0, 0);
        }
        0
    }

    pending!(scalar_offset_to_skb_data_2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:370`, `and_then_at_fp_8` ("Spill a u32
/// scalar at fp-4 and then at fp-8"): `w4 = 4321` stored at `r10 - 4` and at
/// `r10 - 8`, then the 8-byte fill at `r10 - 8`. `SEC("tc") __success
/// __retval(0)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn and_then_at_fp_8(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r4 = u64::from(4321_u32);
        store32(r10, -4, r4);
        store32(r10, -8, r4);
        let _r4 = load64(r10, -8);
        0
    }

    holds!(and_then_at_fp_8 => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:385`, `:425` and `:1077`,
/// `spill_32bit_of_64bit_fail` ("32-bit spill of 64-bit reg should clear
/// ID"), `spill_16bit_of_32bit_fail` ("16-bit spill of 32-bit reg should
/// clear ID") and `fill_32bit_after_spill_64bit_clear_id` ("32-bit fill
/// after 64-bit spill should clear ID"): `r1` holds `0xffffffff << 32` (or
/// `w1 = 0xffff0000`) plus a random bit 3, and its copy `r2` passes a
/// narrow spill and fill (or a 64-bit spill and a 4-byte fill). The fill
/// takes an identity of its own, so the comparison of `r2` with 0 leaves
/// `r1` at its full value, and `r1 >>= 32` (or `r1 >>= 16`) moves the
/// context pointer by `0xffffffff` (or `0xffff`) before the 4-byte load.
/// `SEC("xdp") __failure __msg("math between ctx pointer and 4294967295 is
/// not allowed")`, `__msg("dereference of modified ctx ptr R6 off=65535
/// disallowed")` and the first message again: the kernel ends each load.
const _: () = {
    #[inline(never)]
    fn spill_32bit_of_64bit_fail(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u64,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r6 = context;
        let mut r0 = random;
        r0 &= 0x8;
        let mut r1 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        r1 <<= 32;
        r1 = r1.wrapping_add(r0);
        let _r2 = r1;
        store32(r10, -8, r1);
        let r2 = load32(r10, -8);
        let r3: u64 = 0;
        'l0: {
            if r2 != r3 {
                break 'l0;
            }
        }
        r1 >>= 32;
        r6 = r6.wrapping_add(offset(r1));
        load32(r6, 0)
    }

    #[inline(never)]
    fn spill_16bit_of_32bit_fail(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u64,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r6 = context;
        let mut r0 = random;
        r0 &= 0x8;
        let mut r1 = u64::from(0xffff0000_u32);
        r1 = r1.wrapping_add(r0);
        let _r2 = r1;
        store16(r10, -8, r1);
        let r2 = load16(r10, -8);
        let r3: u64 = 0;
        'l0: {
            if r2 != r3 {
                break 'l0;
            }
        }
        r1 >>= 16;
        r6 = r6.wrapping_add(offset(r1));
        load32(r6, 0)
    }

    #[inline(never)]
    fn fill_32bit_after_spill_64bit_clear_id(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u64,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r6 = context;
        let mut r0 = random;
        r0 &= 0x8;
        let mut r1 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        r1 <<= 32;
        r1 = r1.wrapping_add(r0);
        store64(r10, -8, r1);
        let r2 = load32(r10, -8);
        let r3: u64 = 0;
        'l0: {
            if r2 != r3 {
                break 'l0;
            }
        }
        r1 >>= 32;
        r6 = r6.wrapping_add(offset(r1));
        load32(r6, 0)
    }

    breaks!(
        spill_32bit_of_64bit_fail,
        spill_16bit_of_32bit_fail,
        fill_32bit_after_spill_64bit_clear_id,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:464`, `spill_subregs_preserve_stack_zero`:
/// the stores of 0 (`BPF_ST_MEM` at `r10 - 1`, `r10 - 10`, `r10 - 18`) and
/// of a random `r0` at 1, 2 and 4 bytes leave the zero, unknown and unwritten
/// bytes the log lists (`__msg("fp-8=0m??scalar()")`,
/// `__msg("fp-16=00mm??scalar()")`, `__msg("fp-24=00mm???scalar()")`), and
/// the program returns 0. `SEC("raw_tp") __log_level(2) __success`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn spill_subregs_preserve_stack_zero(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        random: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let r0 = random;
        store8(r10, -1, 0);
        store8(r10, -2, r0);
        store32(r10, -8, r0);
        store16(r10, -10, 0);
        store16(r10, -12, r0);
        store16(r10, -16, r0);
        store16(r10, -18, 0);
        store16(r10, -20, r0);
        store8(r10, -24, r0);
        0
    }

    holds!(spill_subregs_preserve_stack_zero => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:505` to `:637`,
/// `partial_stack_load_preserves_zeros`,
/// `partial_stack_load_preserves_partial_zeros` and
/// `stack_load_preserves_mixed_zero_and_zero_spill`: the 1-byte global
/// `single_byte_buf` (`.data.single_byte_buf`) moves by each narrow or full
/// load from the frame slots the program fills with 0 (`BPF_ST_MEM` of 0
/// at 8 or 4 bytes, the spill of `r0 = 0` at 8 or 4 bytes), and the byte
/// store at the moved pointer stays inside the global since every load
/// answers 0 (`__msg("6: (71) r2 = *(u8 *)(r10 -1)          ; R2=0 R10=fp0
/// fp-8=0")`, `__msg("R2=0")` and the other lines of the log). `SEC("raw_tp")
/// __log_level(2) __success`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn partial_stack_load_preserves_zeros(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        single_byte_buf: &mut [u8; 1],
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        store64(r10, -8, 0);
        let r0: u64 = 0;
        store64(r10, -16, r0);
        let buffer = single_byte_buf.as_mut_ptr();
        let r2 = load8(r10, -1);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load8(r10, -9);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load16(r10, -2);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load16(r10, -10);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load32(r10, -4);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load32(r10, -12);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load64(r10, -8);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load64(r10, -16);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        0
    }

    #[inline(never)]
    fn partial_stack_load_preserves_partial_zeros(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        single_byte_buf: &mut [u8; 1],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -4, 0);
        let buffer = single_byte_buf.as_mut_ptr();
        let r2 = load8(r10, -1);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load16(r10, -2);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load32(r10, -4);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        0
    }

    #[inline(never)]
    fn stack_load_preserves_mixed_zero_and_zero_spill(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        single_byte_buf: &mut [u8; 1],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -4, 0);
        let r0: u64 = 0;
        store32(r10, -8, r0);
        let buffer = single_byte_buf.as_mut_ptr();
        let r2 = load64(r10, -8);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        0
    }

    pending!(
        partial_stack_load_preserves_zeros,
        partial_stack_load_preserves_partial_zeros,
        stack_load_preserves_mixed_zero_and_zero_spill,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:665` and `:742`,
/// `stack_load_preserves_const_precision` and
/// `stack_load_preserves_const_precision_subreg`: the 2-byte global
/// `two_byte_buf` moves by the fill of the constant 1 the program stores
/// with `BPF_ST_MEM` at `r10 - 8` and spills from `r0 = 1` at `r10 - 16`
/// (8 bytes, or 4 bytes for the second program, which then loads both
/// slots whole), and the byte store lands on its second byte
/// (`__msg("10: R1=map_value(map=.data.two_byte_,ks=4,vs=2,imm=1) R2=1")`
/// and the precision lines of the log). `SEC("raw_tp") __log_level(2)
/// __flag(BPF_F_TEST_STATE_FREQ) __success`: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn stack_load_preserves_const_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        two_byte_buf: &mut [u8; 2],
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        store64(r10, -8, 1);
        let r0: u64 = 1;
        store64(r10, -16, r0);
        let buffer = two_byte_buf.as_mut_ptr();
        let r2 = load64(r10, -8);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load64(r10, -16);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        0
    }

    #[inline(never)]
    fn stack_load_preserves_const_precision_subreg(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        two_byte_buf: &mut [u8; 2],
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store32(r10, -8, 1);
        let r0: u64 = 1;
        store32(r10, -16, r0);
        let buffer = two_byte_buf.as_mut_ptr();
        let r2 = load32(r10, -8);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let r2 = load32(r10, -16);
        store8(buffer.wrapping_add(offset(r2)), 0, r2);
        let _r2 = load64(r10, -8);
        let _r2 = load64(r10, -16);
        0
    }

    pending!(
        stack_load_preserves_const_precision,
        stack_load_preserves_const_precision_subreg,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:819` to `:1041`, the ranges and identities
/// the kernel keeps through a spill ("32-bit spilled reg range should be
/// tracked", "64-bit spill of 64-bit reg should assign ID", "32-bit spill of
/// 32-bit reg ...", "16-bit spill of 16-bit reg ...", "8-bit spill of 8-bit
/// reg ...", "spill unbounded reg, then range check src", "32-bit fill after
/// 64-bit spill", "32-bit fill after 64-bit spill of 32-bit value should
/// preserve ID"): each fill keeps the range or the identity of the register
/// it copies, so the load through the unwritten `r9` stands on a dead
/// path. `SEC("xdp") __success __retval(0)`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn spill_32bit_range_track(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        time: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = time;
        r0 &= 65535;
        let _r1 = r0;
        store32(r10, -8, r0);
        if r0 >= 1 {
            let r1 = load32(r10, -8);
            if r1 < 1 {
                return ended();
            }
        }
        0
    }

    #[inline(never)]
    fn spill_64bit_of_64bit_ok(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = random;
        r0 &= i64::from(0x80000000_u32.cast_signed()).cast_unsigned();
        r0 <<= 32;
        store64(r10, -8, r0);
        let r1 = load64(r10, -8);
        let r2: u64 = 0;
        if r1 == r2 && r0 != r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn spill_32bit_of_32bit_ok(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u32,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = u64::from(random);
        r0 = u64::from(low32(r0) & 0x80000000);
        store32(r10, -8, r0);
        let r1 = load32(r10, -8);
        let r2: u64 = 0;
        if r1 == r2 && r0 != r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn spill_16bit_of_16bit_ok(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = random;
        r0 &= 0x8000;
        store16(r10, -8, r0);
        let r1 = load16(r10, -8);
        let r2: u64 = 0;
        if r1 == r2 && r0 != r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn spill_8bit_of_8bit_ok(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = random;
        r0 &= 0x80;
        store8(r10, -8, r0);
        let r1 = load8(r10, -8);
        let r2: u64 = 0;
        if r1 == r2 && r0 != r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn spill_unbounded(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0 = random;
        store64(r10, -8, r0);
        if r0 <= 16 {
            let r0 = load64(r10, -8);
            if r0 > 16 {
                return ended();
            }
        }
        0
    }

    #[inline(never)]
    fn fill_32bit_after_spill_64bit(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = random;
        r0 <<= 32;
        store64(r10, -8, r0);
        let r0 = load32(r10, -8);
        if r0 != 0 {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn fill_32bit_after_spill_64bit_preserve_id(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        random: u32,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = u64::from(random);
        r0 = u64::from(low32(r0) & 0xffffffff);
        store64(r10, -8, r0);
        let r1 = load32(r10, -8);
        let r2: u64 = 0;
        if r1 == r2 && r0 != r2 {
            return ended();
        }
        0
    }

    pending!(
        spill_32bit_range_track,
        spill_64bit_of_64bit_ok,
        spill_32bit_of_32bit_ok,
        spill_16bit_of_16bit_ok,
        spill_8bit_of_8bit_ok,
        spill_unbounded,
        fill_32bit_after_spill_64bit,
        fill_32bit_after_spill_64bit_preserve_id,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:1124` to `:1317`, the slot comparisons of
/// state pruning (`old_imprecise_scalar_vs_cur_stack_misc`,
/// `old_precise_scalar_vs_cur_stack_misc`, `old_stack_misc_vs_cur_scalar`,
/// `old_stack_misc_vs_cur_ctx_ptr`,
/// `old_imprecise_scalar32_vs_cur_stack_misc`): one path spills `r0 = 42` (8 or
/// 4 bytes) or the context pointer into `r10 - 8`, the other writes random
/// bytes at 2 or 4 bytes of the slot, and both reach the 8-byte fill at `r10 -
/// 8` (`__msg("8: safe")`, `__msg("if r1 == 0x2a goto pc+0")`,
/// `__msg("processed 11 insns")`, `__msg("processed 15 insns")`). Where the
/// narrow writes leave bytes of the slot unwritten, the unprivileged loader
/// reads them (`__msg_unpriv("invalid read from stack off -8+2 size 8")`).
/// `SEC("socket") __success __log_level(2) __flag(BPF_F_TEST_STATE_FREQ)`, with
/// `__failure_unpriv` for the first: the kernel loads the other four programs
/// and ends the load of the first for the unprivileged loader.
///
/// The unprivileged loader reads as
/// `old_imprecise_scalar_vs_cur_stack_misc_unprivileged`: the kernel ends the
/// load for it.
const _: () = {
    #[inline(never)]
    fn old_imprecise_scalar_vs_cur_stack_misc(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time_1: u64,
        time_2: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = time_2;
            store16(r10, -8, r0);
            store16(r10, -4, r0);
        } else {
            r0 = 42;
            store64(r10, -8, r0);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn old_imprecise_scalar_vs_cur_stack_misc_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time_1: u64,
        time_2: u64,
    ) -> u64 {
        unprivileged();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = time_2;
            store16(r10, -8, r0);
            store16(r10, -4, r0);
        } else {
            r0 = 42;
            store64(r10, -8, r0);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn old_precise_scalar_vs_cur_stack_misc(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time_1: u64,
        time_2: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = time_2;
            store64(r10, -8, r0);
            store32(r10, -4, r0);
        } else {
            r0 = 42;
            store64(r10, -8, r0);
        }
        let r1 = load64(r10, -8);
        'next: {
            if r1 == 42 {
                break 'next;
            }
        }
        r0
    }

    #[inline(never)]
    fn old_stack_misc_vs_cur_scalar(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time_1: u64,
        time_2: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = 42;
            store64(r10, -8, r0);
        } else {
            r0 = time_2;
            store16(r10, -8, r0);
            store16(r10, -4, r0);
        }
        load64(r10, -8)
    }

    #[inline(never)]
    fn old_stack_misc_vs_cur_ctx_ptr(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time_1: u64,
        time_2: u64,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r9 = context;
        let mut r0 = time_1;
        if r0 == 0 {
            store64(r10, -8, address(r9));
        } else {
            r0 = time_2;
            store64(r10, -8, r0);
            store32(r10, -4, r0);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn old_imprecise_scalar32_vs_cur_stack_misc(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time_1: u64,
        time_2: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = time_1;
        if r0 == 0 {
            r0 = time_2;
            store16(r10, -8, r0);
            store16(r10, -6, r0);
        } else {
            r0 = 42;
            store32(r10, -8, r0);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    holds!(
        old_imprecise_scalar_vs_cur_stack_misc,
        old_precise_scalar_vs_cur_stack_misc,
        old_stack_misc_vs_cur_scalar,
        old_imprecise_scalar32_vs_cur_stack_misc,
        => [LinuxSafe, XDP]
    );
    pending!(old_stack_misc_vs_cur_ctx_ptr => [LinuxSafe, XDP]);
    breaks!(
        old_imprecise_scalar_vs_cur_stack_misc_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:1275` and `:1293`,
/// `stack_noperfmon_reject_invalid_read` ("stack_noperfmon: reject read of
/// invalid slots") and `stack_noperfmon_spill_32bit_onto_64bit_slot`
/// ("stack_noperfmon: narrow spill onto 64-bit scalar spilled slots"): a
/// loader holding `CAP_BPF` without `CAP_PERFMON` reads the 8-byte slot at
/// `r10 - 8` after a 1-byte store, and stores 4 bytes of `r0 = 0` onto the
/// 8-byte spill of the same `r0`. `__success __caps_unpriv(CAP_BPF)
/// __failure_unpriv __msg_unpriv("invalid read from stack off -8+1 size
/// 8")` and `__success __caps_unpriv(CAP_BPF) __success_unpriv`: the kernel
/// ends the load of the first program for that loader and loads the second
/// for both.
///
/// The unprivileged loader with `CAP_BPF` reads as
/// `stack_noperfmon_reject_invalid_read_unprivileged` and
/// `stack_noperfmon_spill_32bit_onto_64bit_slot_unprivileged`: the kernel loads
/// `stack_noperfmon_spill_32bit_onto_64bit_slot` and ends
/// `stack_noperfmon_reject_invalid_read` for it.
const _: () = {
    #[inline(never)]
    fn stack_noperfmon_reject_invalid_read(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r2: u64 = 1;
        let r6 = r10.wrapping_offset(-8);
        store8(r6, 0, r2);
        let _r2 = load64(r6, 0);
        0
    }

    #[inline(never)]
    fn stack_noperfmon_reject_invalid_read_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        capable(CAP_BPF);
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r2: u64 = 1;
        let r6 = r10.wrapping_offset(-8);
        store8(r6, 0, r2);
        let _r2 = load64(r6, 0);
        0
    }

    #[inline(never)]
    fn stack_noperfmon_spill_32bit_onto_64bit_slot(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        store32(r10, -8, r0);
        r0
    }

    #[inline(never)]
    fn stack_noperfmon_spill_32bit_onto_64bit_slot_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        capable(CAP_BPF);
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        store32(r10, -8, r0);
        r0
    }

    holds!(
        stack_noperfmon_reject_invalid_read,
        stack_noperfmon_spill_32bit_onto_64bit_slot,
        stack_noperfmon_spill_32bit_onto_64bit_slot_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        stack_noperfmon_reject_invalid_read_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spill_fill.c:1347`, `var_off_write_over_scalar_spill`:
/// `r7 = 0xdeadbeef00000000 ll` spilled at `r10 - 16`, a 4-byte store of 0
/// at `r10 + (ktime & 4) - 12`, then the 4-byte fill at `r10 - 16`.
/// `SEC("raw_tp") __success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn var_off_write_over_scalar_spill(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        time: u64,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r0 = time;
        let mut r6 = r0;
        r6 &= 4;
        let r7: u64 = 0xdeadbeef00000000;
        store64(r10, -16, r7);
        let mut r8 = r10;
        r8 = r8.wrapping_add(offset(r6));
        r8 = r8.wrapping_offset(-12);
        let r9: u64 = 0;
        store32(r8, 0, r9);
        let _r0 = load32(r10, -16);
        0
    }

    holds!(var_off_write_over_scalar_spill => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:1388`,
/// `partial_fill_from_cleaned_pointer_spill` ("partial fill from cleaned
/// pointer spill"): the context pointer spilled at `r10 - 8`, a checkpoint
/// (`goto +0`), then the 4-byte fill at `r10 - 4` of the high half of the
/// pointer. `SEC("socket") __failure __log_level(2) __msg("invalid size of
/// register fill") __flag(BPF_F_TEST_STATE_FREQ)`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn partial_fill_from_cleaned_pointer_spill(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(context));
        load32(r10, -4)
    }

    breaks!(partial_fill_from_cleaned_pointer_spill => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:1406`, `imprecise_scalar_spill_half_dead`:
/// `r6` holds 0 or 100500 by a random comparison with 42, spills at
/// `r10 - 8`, and the 4-byte fill of the high half at `r10 - 4` moves the
/// 1-byte global `single_byte_buf` before a 1-byte load. The kernel reads
/// the dead high half of the spill as unknown bytes. `SEC("raw_tp")
/// __failure __msg("access may be outside object bounds")
/// __flag(BPF_F_TEST_STATE_FREQ)`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn imprecise_scalar_spill_half_dead(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        single_byte_buf: &[u8; 1],
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0 = random;
        let r6: u64 = if r0 > 42 { 100500 } else { 0 };
        store64(r10, -8, r6);
        let r7 = load32(r10, -4);
        let mut r1 = single_byte_buf.as_ptr();
        r1 = r1.wrapping_add(offset(r7));
        load8(r1, 0)
    }

    breaks!(imprecise_scalar_spill_half_dead => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:1447`, `spill_fill_ptr_to_tp_buffer`: the
/// writable tracepoint buffer at `*(u64 *)(r1 + 0)` spilled at `r10 - 8`
/// fills back into `r7` as the same buffer pointer, and the program stores
/// 8 bytes of 0 through it; the kernel records the 8 bytes for the attach
/// to check. `SEC("raw_tracepoint.w") __success`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn spill_fill_ptr_to_tp_buffer(
        _context: &BpfRawTracepointArgs<
            12,
            BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE,
        >,
        buffer: &mut [u8; 8],
    ) -> u64 {
        let r6 = buffer.as_mut_ptr();
        let slot = r6;
        let r7 = slot;
        let r0: u64 = 0;
        store64(r7, 0, r0);
        0
    }

    holds!(spill_fill_ptr_to_tp_buffer => [LinuxSafe, XDP]);
};

/// `progs/verifier_spill_fill.c:1478`, `spill_fill_const_ptr_to_dynptr`:
/// `bpf_dynptr_from_mem` makes a dynptr over the 16-byte global
/// `dptr_mem_buf`, and the local function `spill_fill_dynptr_subprog`
/// spills its `CONST_PTR_TO_DYNPTR` argument at `r10 - 8`, fills it back and
/// hands it to `bpf_dynptr_data` for 8 bytes. `SEC("socket") __success`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn spill_fill_dynptr_subprog(dptr: *const u8) -> i32 {
        global();
        let slot = dptr;
        let dptr = slot;
        let p = bpf_dynptr_data(dptr, 0, 8);
        if p.is_null() {
            return 0;
        }
        0
    }

    #[inline(never)]
    fn spill_fill_const_ptr_to_dynptr(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        dptr_mem_buf: &mut [u8; 16],
    ) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        bpf_dynptr_from_mem(dptr_mem_buf.as_mut_ptr(), 16, 0, ptr);
        i64::from(spill_fill_dynptr_subprog(ptr)).cast_unsigned()
    }

    pending!(spill_fill_const_ptr_to_dynptr => [LinuxSafe, XDP]);
};

/// `progs/verifier_value_adj_spill.c:17` and `:44`,
/// `is_preserved_across_register_spilling` ("map element value is preserved
/// across register spilling") and `is_marked_on_register_spilling` ("map
/// element value or null is marked on register spilling"): the value of
/// the 48-byte map `map_hash_48b` spilled at `r10 - 184` (past its null check)
/// or at `r10 - 152` (before it) fills back into `r3` as the same value
/// pointer, which takes an 8-byte store of 42, and `exit` returns the value
/// pointer. `__success __failure_unpriv __msg_unpriv("R0 leaks addr")
/// __retval(0)`: the kernel ends both loads for the unprivileged loader.
///
/// The unprivileged loader reads as
/// `is_marked_on_register_spilling_unprivileged` and
/// `is_preserved_across_register_spilling_unprivileged`: the kernel ends both
/// loads for it.
const _: () = {
    #[inline(never)]
    fn is_preserved_across_register_spilling(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r1: u64 = 42;
        store64(r0, 0, r1);
        let slot = r0;
        let r3 = slot;
        let r1: u64 = 42;
        store64(r3, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn is_preserved_across_register_spilling_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r1: u64 = 42;
        store64(r0, 0, r1);
        let slot = r0;
        let r3 = slot;
        let r1: u64 = 42;
        store64(r3, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn is_marked_on_register_spilling(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let slot = r0;
        if r0.is_null() {
            return 0;
        }
        let r3 = slot;
        let r1: u64 = 42;
        store64(r3, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn is_marked_on_register_spilling_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let slot = r0;
        if r0.is_null() {
            return 0;
        }
        let r3 = slot;
        let r1: u64 = 42;
        store64(r3, 0, r1);
        address(r0)
    }

    pending!(is_preserved_across_register_spilling => [LinuxSafe, XDP]);
    pending!(is_marked_on_register_spilling => [LinuxSafe, XDP]);
    breaks!(
        is_preserved_across_register_spilling_unprivileged,
        is_marked_on_register_spilling_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv_perf.c:7`, `fill_of_different_pointers_ldx`
/// ("unpriv: spill/fill of different pointers ldx"): the slot `r10 - 8`
/// holds the frame pointer `r10 - 176` where the context pointer `r1`
/// differs from 0 and the context pointer itself where it equals 0, and
/// one load `r1 = *(u64 *)(r1 + 168)` (the offset of `sample_period` in
/// `struct bpf_perf_event_data`) reads through the fill on both paths.
/// `SEC("perf_event") __failure __msg("same insn cannot be used with
/// different pointers")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn fill_of_different_pointers_ldx(
        context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 176];
        let r10 = frame.as_mut_ptr().wrapping_add(176);
        let r6 = r10.wrapping_offset(-8);
        let r1 = context;
        if !r1.is_null() {
            let r2 = r10.wrapping_offset(-176);
            store64(r6, 0, address(r2));
        }
        if r1.is_null() {
            store64(r6, 0, address(r1));
        }
        let r1 = load64(r6, 0);
        let _r1 = load64(core::ptr::with_exposed_provenance(offset(r1)), 168);
        0
    }

    breaks!(fill_of_different_pointers_ldx => [LinuxSafe, XDP]);
};

/// `verifier/bpf_st_mem.c:1` to `:62`, "BPF_ST_MEM stack imm non-zero",
/// "BPF_ST_MEM stack imm zero" and "BPF_ST_MEM stack imm zero, variable
/// offset": the immediate store of 42 at `r10 - 8` fills back as 42, so
/// `r0 += -42` answers 0; the store of 0 fills back as 0 at bytes `-8`,
/// `-4` and `-1`; and a 1-byte store of 0 at `r10 + r0 - 32`, `r0` at most
/// 16, keeps the zero byte at `r10 - 20`. The `sk_lookup` program returns 0
/// or 1, so an exit with any other `r0` stands on a dead path.
/// `.prog_type = BPF_PROG_TYPE_SK_LOOKUP`, `.result = ACCEPT`: the kernel
/// loads each program.
const _: () = {
    #[inline(never)]
    fn bpf_st_mem_stack_imm_non_zero(
        _context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 42);
        let mut r0 = load64(r10, -8);
        r0 = r0.wrapping_add(i64::from(-42_i32).cast_unsigned());
        if r0 > 1 {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn bpf_st_mem_stack_imm_zero(
        _context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r0: u64 = 0;
        let r1 = load8(r10, -8);
        r0 = r0.wrapping_add(r1);
        let r1 = load8(r10, -4);
        r0 = r0.wrapping_add(r1);
        let r1 = load8(r10, -1);
        r0 = r0.wrapping_add(r1);
        if r0 > 1 {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn bpf_st_mem_stack_imm_zero_variable_offset(
        _context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10: u64 = 32;
        let index = offset(r10.wrapping_sub(16));
        frame[index..index + 8].copy_from_slice(&0_u64.to_le_bytes());
        let index = offset(r10.wrapping_sub(24));
        frame[index..index + 8].copy_from_slice(&0_u64.to_le_bytes());
        let mut r0 = random;
        if r0 > 16 {
            return 0;
        }
        r0 = r0.wrapping_sub(32);
        r0 = r0.wrapping_add(r10);
        frame[offset(r0)] = 0;
        let r0 = u64::from(frame[offset(r10.wrapping_sub(20))]);
        if r0 > 1 {
            return ended();
        }
        r0
    }

    pending!(
        bpf_st_mem_stack_imm_non_zero,
        bpf_st_mem_stack_imm_zero,
        bpf_st_mem_stack_imm_zero_variable_offset,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/bpf_st_mem.c:63`, "BPF_ST_MEM stack imm sign": the immediate
/// store of `-44` at `r10 - 8` fills back as the sign-extended `-44`, so
/// `if r0 s< 0` reaches `r0 = 0`, and the return of `-1`, outside the 0 and
/// 1 a `sk_lookup` program returns, stands on a dead path.
/// `.result = VERBOSE_ACCEPT`, `.errstr = "0: (7a) *(u64 *)(r10 -8) = -44
/// ; R10=fp0 fp-8=-44 2: (c5) if r0 s< 0x0 goto pc+2 R0=-44"`: the kernel
/// loads the program.
const _: () = {
    #[inline(never)]
    fn bpf_st_mem_stack_imm_sign(
        _context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, i64::from(-44_i32).cast_unsigned());
        let r0 = load64(r10, -8);
        if r0.cast_signed() < 0 {
            return 0;
        }
        ended()
    }

    pending!(bpf_st_mem_stack_imm_sign => [LinuxSafe, XDP]);
};

/// `verifier/basic_stx_ldx.c:1` to `:46`, "invalid src register in STX",
/// "invalid dst register in STX", "invalid dst register in ST", "invalid
/// src register in LDX", "invalid dst register in LDX": a store or load
/// names register 15, 14, 12 or 11, past the eleven registers `r0` to
/// `r10`. `.errstr = "R15 is invalid"`, `"R14 is invalid"`, `"R12 is
/// invalid"`, `"R11 is invalid"`, `.result = REJECT`: the kernel ends each
/// load for both loaders.
const _: () = {
    #[inline(never)]
    fn invalid_src_register_in_stx(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_dst_register_in_stx(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_dst_register_in_st(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_src_register_in_ldx(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_dst_register_in_ldx(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    breaks!(
        invalid_src_register_in_stx,
        invalid_dst_register_in_stx,
        invalid_dst_register_in_st,
        invalid_src_register_in_ldx,
        invalid_dst_register_in_ldx,
        => [LinuxSafe, XDP]
    );
};
